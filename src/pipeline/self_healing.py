"""Self-healing pipeline for LLM-powered CTI extraction with schema validation."""

import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from src.config import Config, get_config
from src.llm.corrector import CTICorrector
from src.llm.extractor import CTIExtraction, CTIExtractor
from src.llm.providers import LLMProvider, get_llm_provider
from src.typedb.client import TypeDBClient
from src.typedb.query_builder import CTIEntity, CTIRelationship, QueryBuilder
from src.typedb.validator import SchemaValidator, ValidationError, ValidationResult


class PipelineStage(str, Enum):
    """Stages of the pipeline."""

    EXTRACTION = "extraction"
    VALIDATION = "validation"
    CORRECTION = "correction"
    INSERTION = "insertion"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class CorrectionAttempt:
    """Record of a correction attempt."""

    attempt_number: int
    error: ValidationError
    original_extraction: dict[str, Any]
    corrected_extraction: Optional[dict[str, Any]]
    success: bool
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class PipelineResult:
    """Result of a pipeline execution."""

    stage: PipelineStage
    success: bool
    extraction: Optional[CTIExtraction] = None
    entities_inserted: int = 0
    relationships_inserted: int = 0
    correction_attempts: list[CorrectionAttempt] = field(default_factory=list)
    errors: list[ValidationError] = field(default_factory=list)
    execution_time_ms: float = 0

    def summary(self) -> dict[str, Any]:
        """Generate a summary of the pipeline result."""
        return {
            "stage": self.stage.value,
            "success": self.success,
            "entities_inserted": self.entities_inserted,
            "relationships_inserted": self.relationships_inserted,
            "correction_attempts": len(self.correction_attempts),
            "errors": len(self.errors),
            "execution_time_ms": self.execution_time_ms,
        }


class SelfHealingPipeline:
    """Orchestrates CTI extraction with self-healing validation."""

    def __init__(
        self,
        config: Optional[Config] = None,
        client: Optional[TypeDBClient] = None,
        provider: Optional[LLMProvider] = None,
        console: Optional[Console] = None,
    ):
        """Initialize the pipeline.

        Args:
            config: Application configuration.
            client: TypeDB client.
            provider: LLM provider.
            console: Rich console for output.
        """
        self.config = config or get_config()
        self.client = client or TypeDBClient(self.config.typedb)
        self.provider = provider or get_llm_provider(config=self.config.llm)
        self.console = console or Console()

        self.extractor = CTIExtractor(provider=self.provider)
        self.corrector = CTICorrector(provider=self.provider)
        self.validator: Optional[SchemaValidator] = None
        self.query_builder = QueryBuilder()

    def _ensure_validator(self) -> SchemaValidator:
        """Ensure validator is initialized with connected client."""
        if self.validator is None:
            self.client.connect()
            self.validator = SchemaValidator(self.client)
        return self.validator

    def setup_database(self, drop_existing: bool = True) -> None:
        """Set up the TypeDB database with schema.

        Args:
            drop_existing: If True, drop existing database first.
        """
        self.console.print("[bold blue]Setting up TypeDB database...[/bold blue]")

        self.client.connect()
        self.client.setup_database(
            schema_path=self.config.schema_path,
            drop_existing=drop_existing,
        )

        self.console.print(
            f"[green]Database '{self.config.typedb.database}' ready with schema loaded.[/green]"
        )

    def _extraction_to_entities_and_relationships(
        self, extraction: CTIExtraction
    ) -> tuple[list[CTIEntity], list[CTIRelationship]]:
        """Convert extraction to entities and relationships."""
        extraction_dict = extraction.model_dump(exclude_none=True)
        return QueryBuilder.from_extraction(extraction_dict)

    def _try_insert(
        self,
        entities: list[CTIEntity],
        relationships: list[CTIRelationship],
        dry_run: bool = False,
    ) -> list[ValidationResult]:
        """Try to insert entities and relationships.

        Args:
            entities: Entities to insert.
            relationships: Relationships to insert.
            dry_run: If True, only validate without inserting.

        Returns:
            List of validation results.
        """
        validator = self._ensure_validator()
        return validator.validate_extraction(entities, relationships, dry_run=dry_run)

    def _display_extraction(self, extraction: CTIExtraction) -> None:
        """Display extraction results."""
        table = Table(title="Extracted Entities")
        table.add_column("Type", style="cyan")
        table.add_column("Name", style="green")
        table.add_column("STIX ID", style="dim")

        for entity in extraction.entities:
            table.add_row(entity.type, entity.name, entity.stix_id[:40] + "...")

        self.console.print(table)

        if extraction.relationships:
            rel_table = Table(title="Extracted Relationships")
            rel_table.add_column("Type", style="yellow")
            rel_table.add_column("Source", style="cyan")
            rel_table.add_column("Target", style="green")

            for rel in extraction.relationships:
                # Truncate IDs for display
                source = rel.source_ref.split("--")[0]
                target = rel.target_ref.split("--")[0]
                rel_table.add_row(rel.type, source, target)

            self.console.print(rel_table)

    def _display_error(self, error: ValidationError) -> None:
        """Display a validation error."""
        self.console.print(
            Panel(
                f"[bold red]Error Type:[/bold red] {error.error_type.value}\n\n"
                f"[bold]Message:[/bold] {error.message}\n\n"
                f"[bold green]Suggestion:[/bold green] {error.suggestion}",
                title="Schema Validation Error",
                border_style="red",
            )
        )

    def process(
        self,
        text: str,
        max_corrections: Optional[int] = None,
        dry_run: bool = False,
        verbose: bool = False,
    ) -> PipelineResult:
        """Process a CTI report through the self-healing pipeline.

        Args:
            text: The unstructured CTI report text.
            max_corrections: Maximum correction attempts. Uses config default if not provided.
            dry_run: If True, only validate without inserting.
            verbose: If True, show detailed progress.

        Returns:
            Pipeline execution result.
        """
        start_time = time.time()
        max_corrections = max_corrections or self.config.pipeline.max_correction_attempts
        verbose = verbose or self.config.pipeline.verbose

        result = PipelineResult(stage=PipelineStage.EXTRACTION, success=False)

        # Stage 1: Extract CTI from text
        self.console.print("\n[bold blue]Stage 1: Extracting CTI data...[/bold blue]")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console,
            transient=True,
        ) as progress:
            task = progress.add_task("Calling LLM for extraction...", total=None)
            extraction = self.extractor.extract(text)
            progress.update(task, completed=True)

        result.extraction = extraction

        if verbose:
            self._display_extraction(extraction)

        self.console.print(
            f"[green]Extracted {len(extraction.entities)} entities and "
            f"{len(extraction.relationships)} relationships.[/green]"
        )

        # Convert to TypeDB format
        entities, relationships = self._extraction_to_entities_and_relationships(extraction)

        # Stage 2: Validate and potentially correct
        result.stage = PipelineStage.VALIDATION
        self.console.print("\n[bold blue]Stage 2: Validating against schema...[/bold blue]")

        current_extraction = extraction
        current_entities = entities
        current_relationships = relationships

        for attempt in range(max_corrections + 1):
            validation_results = self._try_insert(
                current_entities, current_relationships, dry_run=True
            )

            # Check for errors
            errors = [r for r in validation_results if r.failed]

            if not errors:
                # All valid! Now actually insert (unless dry run)
                self.console.print("[green]Schema validation passed![/green]")
                result.stage = PipelineStage.INSERTION

                if not dry_run:
                    self.console.print(
                        "\n[bold blue]Stage 3: Inserting into TypeDB...[/bold blue]"
                    )
                    insert_results = self._try_insert(
                        current_entities, current_relationships, dry_run=False
                    )
                    insert_errors = [r for r in insert_results if r.failed]

                    if insert_errors:
                        result.errors.extend([r.error for r in insert_errors if r.error])
                        result.stage = PipelineStage.FAILED
                        self.console.print("[red]Insertion failed![/red]")
                        # Display the first insertion error for debugging
                        for err_result in insert_errors[:1]:
                            if err_result.error:
                                self._display_error(err_result.error)
                    else:
                        result.entities_inserted = len(current_entities)
                        result.relationships_inserted = len(current_relationships)
                        result.stage = PipelineStage.COMPLETE
                        self.console.print(
                            f"[green]Successfully inserted {result.entities_inserted} entities "
                            f"and {result.relationships_inserted} relationships.[/green]"
                        )
                else:
                    result.stage = PipelineStage.COMPLETE
                    self.console.print("[yellow](Dry run - no data inserted)[/yellow]")

                result.success = True
                break

            # We have errors - attempt correction
            first_error = errors[0].error
            if first_error is None:
                continue

            result.errors.append(first_error)

            if attempt >= max_corrections:
                self.console.print(
                    f"[red]Max correction attempts ({max_corrections}) reached.[/red]"
                )
                result.stage = PipelineStage.FAILED
                break

            # Stage 3: Correction
            result.stage = PipelineStage.CORRECTION
            self.console.print(
                f"\n[bold yellow]Correction attempt {attempt + 1}/{max_corrections}[/bold yellow]"
            )

            if verbose:
                self._display_error(first_error)

            # Try simple fix first
            simple_fix = self.corrector.apply_simple_fixes(current_extraction, first_error)

            if simple_fix is not None:
                self.console.print("[cyan]Applied automatic fix.[/cyan]")
                current_extraction = simple_fix
            else:
                # Call LLM for correction
                self.console.print("[cyan]Calling LLM for correction...[/cyan]")
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    console=self.console,
                    transient=True,
                ) as progress:
                    task = progress.add_task("Generating correction...", total=None)
                    current_extraction = self.corrector.correct(current_extraction, first_error)
                    progress.update(task, completed=True)

            # Record correction attempt
            result.correction_attempts.append(
                CorrectionAttempt(
                    attempt_number=attempt + 1,
                    error=first_error,
                    original_extraction=extraction.model_dump(exclude_none=True),
                    corrected_extraction=current_extraction.model_dump(exclude_none=True),
                    success=True,  # We'll know on next iteration
                )
            )

            if verbose:
                self._display_extraction(current_extraction)

            # Convert corrected extraction
            current_entities, current_relationships = (
                self._extraction_to_entities_and_relationships(current_extraction)
            )

        result.extraction = current_extraction
        result.execution_time_ms = (time.time() - start_time) * 1000

        return result

    def process_file(
        self,
        file_path: Path,
        max_corrections: Optional[int] = None,
        dry_run: bool = False,
        verbose: bool = False,
    ) -> PipelineResult:
        """Process a CTI report file through the pipeline.

        Args:
            file_path: Path to the report file.
            max_corrections: Maximum correction attempts.
            dry_run: If True, only validate without inserting.
            verbose: If True, show detailed progress.

        Returns:
            Pipeline execution result.
        """
        self.console.print(f"\n[bold]Processing: {file_path.name}[/bold]")
        text = file_path.read_text()
        return self.process(text, max_corrections, dry_run, verbose)

    def demo(self, verbose: bool = True) -> None:
        """Run a demo showing the self-healing loop.

        This processes all sample reports and shows the correction process.
        """
        self.console.print(
            Panel(
                "[bold]Schema-Guided Generation Demo[/bold]\n\n"
                "This demo shows how TypeDB's schema acts as a semantic guardrail "
                "for LLM-generated CTI data, catching and correcting structural errors.",
                title="Self-Healing Pipeline",
                border_style="blue",
            )
        )

        # Set up database
        self.setup_database()

        # Process sample reports
        samples_dir = self.config.samples_path

        if not samples_dir.exists():
            self.console.print("[yellow]No sample reports found.[/yellow]")
            return

        report_files = list(samples_dir.glob("*.txt"))

        if not report_files:
            self.console.print("[yellow]No .txt files found in samples/reports/[/yellow]")
            return

        results = []
        for report_file in report_files:
            result = self.process_file(report_file, verbose=verbose)
            results.append((report_file.name, result))

        # Summary
        self.console.print("\n" + "=" * 60)
        self.console.print("[bold]Demo Summary[/bold]\n")

        summary_table = Table()
        summary_table.add_column("Report", style="cyan")
        summary_table.add_column("Status", style="bold")
        summary_table.add_column("Entities")
        summary_table.add_column("Relations")
        summary_table.add_column("Corrections")

        for name, result in results:
            status = "[green]Success" if result.success else "[red]Failed"
            summary_table.add_row(
                name,
                status,
                str(result.entities_inserted),
                str(result.relationships_inserted),
                str(len(result.correction_attempts)),
            )

        self.console.print(summary_table)
