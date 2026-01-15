"""CLI entry point for Schema-Guided Generation."""

import json
import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.panel import Panel

from src.config import get_config, LLMProviderType
from src.pipeline.self_healing import SelfHealingPipeline
from src.typedb.client import TypeDBClient


console = Console()


@click.group()
@click.option(
    "--verbose", "-v",
    is_flag=True,
    help="Enable verbose output",
)
@click.pass_context
def cli(ctx: click.Context, verbose: bool) -> None:
    """Schema-Guided Generation: TypeDB Semantic Guardrails for LLM-Populated Knowledge Graphs.

    This tool extracts structured CTI data from unstructured reports using LLMs,
    validates against TypeDB's schema, and self-corrects errors automatically.
    """
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose


@cli.command()
@click.option(
    "--keep-existing", "-k",
    is_flag=True,
    default=False,
    help="Keep existing database (default: drop and recreate)",
)
@click.pass_context
def setup(ctx: click.Context, keep_existing: bool) -> None:
    """Set up the TypeDB database with the CTI schema.

    This creates the database and loads the TypeQL schema.
    By default, drops and recreates the database. Use --keep-existing to preserve data.
    """
    config = get_config()

    console.print(Panel(
        f"[bold]Setting up TypeDB Database[/bold]\n\n"
        f"Host: {config.typedb.address}\n"
        f"Database: {config.typedb.database}\n"
        f"Schema: {config.schema_path}",
        title="Setup",
        border_style="blue",
    ))

    try:
        pipeline = SelfHealingPipeline(console=console)
        pipeline.setup_database(drop_existing=not keep_existing)
        console.print("\n[green]Setup complete![/green]")

    except Exception as e:
        console.print(f"\n[red]Setup failed: {e}[/red]")
        sys.exit(1)


@cli.command()
@click.argument("report_path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--max-corrections", "-m",
    type=int,
    default=None,
    help="Maximum correction attempts (default: 3)",
)
@click.option(
    "--dry-run", "-n",
    is_flag=True,
    help="Validate only, don't insert data",
)
@click.option(
    "--output", "-o",
    type=click.Path(path_type=Path),
    help="Output file for extracted JSON",
)
@click.pass_context
def ingest(
    ctx: click.Context,
    report_path: Path,
    max_corrections: Optional[int],
    dry_run: bool,
    output: Optional[Path],
) -> None:
    """Ingest a CTI report and extract structured data.

    REPORT_PATH is the path to a text file containing the threat intelligence report.
    """
    verbose = ctx.obj.get("verbose", False)

    console.print(Panel(
        f"[bold]Processing CTI Report[/bold]\n\n"
        f"File: {report_path}\n"
        f"Dry Run: {dry_run}\n"
        f"Max Corrections: {max_corrections or 'default (3)'}",
        title="Ingest",
        border_style="blue",
    ))

    try:
        pipeline = SelfHealingPipeline(console=console)
        result = pipeline.process_file(
            report_path,
            max_corrections=max_corrections,
            dry_run=dry_run,
            verbose=verbose,
        )

        # Output results
        if output and result.extraction:
            extraction_dict = result.extraction.model_dump(exclude_none=True)
            output.write_text(json.dumps(extraction_dict, indent=2))
            console.print(f"\n[green]Extraction saved to: {output}[/green]")

        # Exit code based on success
        if not result.success:
            console.print(f"\n[red]Processing failed at stage: {result.stage.value}[/red]")
            sys.exit(1)

    except Exception as e:
        console.print(f"\n[red]Processing failed: {e}[/red]")
        if verbose:
            import traceback
            console.print(traceback.format_exc())
        sys.exit(1)


@cli.command()
@click.option(
    "--provider", "-p",
    type=click.Choice(["openai", "anthropic"]),
    help="LLM provider to use",
)
@click.pass_context
def demo(ctx: click.Context, provider: Optional[str]) -> None:
    """Run a demo of the self-healing pipeline.

    This processes sample CTI reports and demonstrates the schema validation
    and correction loop.
    """
    verbose = ctx.obj.get("verbose", False)

    console.print(Panel(
        "[bold]Schema-Guided Generation Demo[/bold]\n\n"
        "This demo shows how TypeDB's schema acts as a semantic guardrail\n"
        "for LLM-generated CTI data, catching and correcting structural errors.",
        title="Demo",
        border_style="blue",
    ))

    try:
        config = get_config()

        # Override provider if specified
        if provider:
            config.llm.provider = LLMProviderType(provider)

        pipeline = SelfHealingPipeline(config=config, console=console)
        pipeline.demo(verbose=verbose)

    except Exception as e:
        console.print(f"\n[red]Demo failed: {e}[/red]")
        if verbose:
            import traceback
            console.print(traceback.format_exc())
        sys.exit(1)


@cli.command()
@click.argument("text", required=False)
@click.option(
    "--file", "-f",
    type=click.Path(exists=True, path_type=Path),
    help="Read text from file instead of argument",
)
@click.pass_context
def extract(ctx: click.Context, text: Optional[str], file: Optional[Path]) -> None:
    """Extract CTI data from text without database insertion.

    Useful for testing extraction without TypeDB running.
    """
    verbose = ctx.obj.get("verbose", False)

    if file:
        text = file.read_text()
    elif not text:
        console.print("[red]Provide text as argument or use --file[/red]")
        sys.exit(1)

    try:
        from src.llm.extractor import CTIExtractor
        from src.llm.providers import get_llm_provider

        console.print("[bold blue]Extracting CTI data...[/bold blue]\n")

        provider = get_llm_provider()
        extractor = CTIExtractor(provider=provider)

        extraction = extractor.extract(text)

        # Pretty print the result
        result = extraction.model_dump(exclude_none=True)
        console.print_json(json.dumps(result, indent=2))

    except Exception as e:
        console.print(f"\n[red]Extraction failed: {e}[/red]")
        if verbose:
            import traceback
            console.print(traceback.format_exc())
        sys.exit(1)


@cli.command()
@click.pass_context
def check(ctx: click.Context) -> None:
    """Check configuration and connectivity.

    Verifies that TypeDB is accessible and API keys are configured.
    """
    config = get_config()

    console.print("[bold]Configuration Check[/bold]\n")

    # Check TypeDB
    console.print(f"TypeDB Address: {config.typedb.address}")
    try:
        client = TypeDBClient(config.typedb)
        client.connect()
        console.print("[green]  TypeDB: Connected[/green]")

        if client.database_exists():
            console.print(f"[green]  Database '{config.typedb.database}' exists[/green]")
        else:
            console.print(f"[yellow]  Database '{config.typedb.database}' not found[/yellow]")

        client.close()
    except Exception as e:
        console.print(f"[red]  TypeDB: Connection failed - {e}[/red]")

    # Check LLM
    console.print(f"\nLLM Provider: {config.llm.provider.value}")
    console.print(f"  Model: {config.llm.get_model()}")

    if config.llm.provider.value == "openai":
        if config.llm.openai_api_key:
            key_preview = config.llm.openai_api_key[:8] + "..." + config.llm.openai_api_key[-4:]
            console.print(f"[green]  API Key: {key_preview}[/green]")
        else:
            console.print("[red]  API Key: Not configured[/red]")
    else:
        if config.llm.anthropic_api_key:
            key_preview = config.llm.anthropic_api_key[:8] + "..." + config.llm.anthropic_api_key[-4:]
            console.print(f"[green]  API Key: {key_preview}[/green]")
        else:
            console.print("[red]  API Key: Not configured[/red]")

    # Check schema
    console.print(f"\nSchema Path: {config.schema_path}")
    if config.schema_path.exists():
        console.print("[green]  Schema file exists[/green]")
    else:
        console.print("[red]  Schema file not found[/red]")


if __name__ == "__main__":
    cli()
