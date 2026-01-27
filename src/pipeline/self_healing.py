"""Self-healing pipeline for LLM-powered CTI extraction with schema validation."""

import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional, Union

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskID
from rich.table import Table

from src.config import Config, get_config
from src.llm.corrector import CTICorrector
from src.llm.extractor import CTIExtraction, ExtractedEntity, ExtractedRelationship, CTIExtractor
from src.llm.providers import LLMProvider, get_llm_provider
from src.typedb.client import TypeDBClient
from src.typedb.query_builder import CTIEntity, CTIRelationship, QueryBuilder, RELATIONSHIP_ROLES
from src.typedb.validator import SchemaValidator, ValidationError, ValidationResult


class PipelineStage(str, Enum):
    """Stages of the pipeline."""

    EXTRACTION = "extraction"
    INSERTION = "insertion"
    CORRECTION = "correction"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class QueryCorrection:
    """Record of a single correction for a query."""

    attempt: int
    error: ValidationError
    fix_description: str
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class QueryResult:
    """Result of processing a single query with its correction history."""

    query_type: str  # "entity" or "relationship"
    item_name: str  # Display name (e.g., "threat_actor 'APT28'")
    item_index: int  # Position in the list (1-based)
    total_items: int  # Total count for progress display
    original_query: str
    final_query: Optional[str] = None
    success: bool = False
    attempts: int = 0
    corrections: list[QueryCorrection] = field(default_factory=list)
    final_error: Optional[ValidationError] = None

    @property
    def needed_correction(self) -> bool:
        """Check if this query needed any corrections."""
        return len(self.corrections) > 0


@dataclass
class PipelineResult:
    """Result of a pipeline execution."""

    stage: PipelineStage
    success: bool
    extraction: Optional[CTIExtraction] = None
    entities_inserted: int = 0
    relationships_inserted: int = 0
    query_results: list[QueryResult] = field(default_factory=list)
    errors: list[ValidationError] = field(default_factory=list)
    execution_time_ms: float = 0

    @property
    def total_corrections(self) -> int:
        """Total number of corrections across all queries."""
        return sum(len(qr.corrections) for qr in self.query_results)

    @property
    def queries_needing_correction(self) -> list[QueryResult]:
        """Get queries that needed at least one correction."""
        return [qr for qr in self.query_results if qr.needed_correction]

    @property
    def failed_queries(self) -> list[QueryResult]:
        """Get queries that ultimately failed."""
        return [qr for qr in self.query_results if not qr.success]

    def summary(self) -> dict[str, Any]:
        """Generate a summary of the pipeline result."""
        return {
            "stage": self.stage.value,
            "success": self.success,
            "entities_inserted": self.entities_inserted,
            "relationships_inserted": self.relationships_inserted,
            "total_queries": len(self.query_results),
            "queries_corrected": len(self.queries_needing_correction),
            "total_corrections": self.total_corrections,
            "queries_failed": len(self.failed_queries),
            "execution_time_ms": self.execution_time_ms,
        }


# Keep for backwards compatibility
@dataclass
class CorrectionAttempt:
    """Record of a correction attempt (legacy, for compatibility)."""

    attempt_number: int
    error: ValidationError
    original_extraction: dict[str, Any]
    corrected_extraction: Optional[dict[str, Any]]
    success: bool
    timestamp: datetime = field(default_factory=datetime.now)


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

    def _get_entity_display_name(self, entity: ExtractedEntity) -> str:
        """Get a display name for an entity."""
        name = entity.name or entity.stix_id.split("--")[1][:8]
        return f"{entity.type} '{name}'"

    def _get_relationship_display_name(
        self, rel: ExtractedRelationship, extraction: CTIExtraction
    ) -> str:
        """Get a display name for a relationship."""
        # Find source and target names
        source_name = rel.source_ref.split("--")[0]
        target_name = rel.target_ref.split("--")[0]

        for entity in extraction.entities:
            if entity.stix_id == rel.source_ref:
                source_name = entity.name or source_name
            if entity.stix_id == rel.target_ref:
                target_name = entity.name or target_name

        return f"{rel.type}: {source_name} → {target_name}"

    def _try_single_query(
        self, query: str, dry_run: bool = False
    ) -> ValidationResult:
        """Try to execute a single query."""
        validator = self._ensure_validator()
        return validator.validate_query(query, dry_run=dry_run)

    def _correct_entity(
        self,
        entity: ExtractedEntity,
        error: ValidationError,
        extraction: CTIExtraction,
    ) -> tuple[ExtractedEntity, str]:
        """Correct a single entity based on an error.

        Returns:
            Tuple of (corrected entity, description of fix)
        """
        # Try simple programmatic fix first
        simple_fix = self.corrector.apply_simple_fixes(
            CTIExtraction(entities=[entity], relationships=[]),
            error
        )

        if simple_fix is not None and simple_fix.entities:
            fixed_entity = simple_fix.entities[0]
            fix_desc = self._describe_entity_change(entity, fixed_entity)
            return fixed_entity, fix_desc or "Applied automatic fix"

        # Call LLM for correction
        # Create a mini-extraction with just this entity for focused correction
        mini_extraction = CTIExtraction(
            entities=[entity],
            relationships=[r for r in extraction.relationships
                          if r.source_ref == entity.stix_id or r.target_ref == entity.stix_id]
        )

        corrected = self.corrector.correct(mini_extraction, error)

        if corrected.entities:
            fixed_entity = corrected.entities[0]
            fix_desc = self._describe_entity_change(entity, fixed_entity)
            return fixed_entity, fix_desc or "LLM correction applied"

        return entity, "No fix found"

    def _correct_relationship(
        self,
        rel: ExtractedRelationship,
        error: ValidationError,
        extraction: CTIExtraction,
    ) -> tuple[ExtractedRelationship, str]:
        """Correct a single relationship based on an error.

        Returns:
            Tuple of (corrected relationship, description of fix)
        """
        # Create mini-extraction with the relationship and its connected entities
        connected_entities = [
            e for e in extraction.entities
            if e.stix_id == rel.source_ref or e.stix_id == rel.target_ref
        ]

        mini_extraction = CTIExtraction(
            entities=connected_entities,
            relationships=[rel]
        )

        corrected = self.corrector.correct(mini_extraction, error)

        if corrected.relationships:
            fixed_rel = corrected.relationships[0]
            fix_desc = self._describe_relationship_change(rel, fixed_rel)
            return fixed_rel, fix_desc or "LLM correction applied"

        return rel, "No fix found"

    def _describe_entity_change(
        self, old: ExtractedEntity, new: ExtractedEntity
    ) -> str:
        """Describe changes between two entities."""
        changes = []

        if old.type != new.type:
            changes.append(f"type: {old.type} → {new.type}")

        old_dict = old.model_dump(exclude_none=True)
        new_dict = new.model_dump(exclude_none=True)

        # Check for removed attributes
        for key in old_dict:
            if key not in new_dict and key not in ("type", "stix_id", "name"):
                changes.append(f"removed {key}")

        # Check for added/changed attributes
        for key in new_dict:
            if key not in ("type", "stix_id", "name"):
                if key not in old_dict:
                    changes.append(f"added {key}")
                elif old_dict.get(key) != new_dict[key]:
                    changes.append(f"changed {key}")

        return "; ".join(changes) if changes else ""

    def _describe_relationship_change(
        self, old: ExtractedRelationship, new: ExtractedRelationship
    ) -> str:
        """Describe changes between two relationships."""
        changes = []

        if old.type != new.type:
            changes.append(f"type: {old.type} → {new.type}")
        if old.source_ref != new.source_ref:
            changes.append("changed source")
        if old.target_ref != new.target_ref:
            changes.append("changed target")

        return "; ".join(changes) if changes else ""

    def _display_extraction(self, extraction: CTIExtraction) -> None:
        """Display extraction results."""
        table = Table(title="Extracted Entities")
        table.add_column("Type", style="cyan")
        table.add_column("Name", style="green")
        table.add_column("STIX ID", style="dim")

        for entity in extraction.entities:
            table.add_row(entity.type, entity.name or "(no name)", entity.stix_id)

        self.console.print(table)

        if extraction.relationships:
            rel_table = Table(title="Extracted Relationships")
            rel_table.add_column("Type", style="yellow")
            rel_table.add_column("Source", style="cyan")
            rel_table.add_column("Target", style="green")

            for rel in extraction.relationships:
                source = rel.source_ref.split("--")[0]
                target = rel.target_ref.split("--")[0]
                rel_table.add_row(rel.type, source, target)

            self.console.print(rel_table)

    def _display_query_progress(
        self,
        query_result: QueryResult,
        verbose: bool = False,
    ) -> None:
        """Display progress for a single query."""
        prefix = f"  [{query_result.item_index}/{query_result.total_items}]"

        if query_result.success:
            if query_result.needed_correction:
                # Success after correction(s)
                correction_count = len(query_result.corrections)
                self.console.print(
                    f"{prefix} [green]✓[/green] {query_result.item_name} "
                    f"[yellow](corrected after {correction_count} attempt(s))[/yellow]"
                )
            else:
                # First-try success
                self.console.print(
                    f"{prefix} [green]✓[/green] {query_result.item_name}"
                )
        else:
            # Failed
            self.console.print(
                f"{prefix} [red]✗[/red] {query_result.item_name} "
                f"[red](failed after {query_result.attempts} attempt(s))[/red]"
            )

        # Show correction details in verbose mode
        if verbose and query_result.corrections:
            for corr in query_result.corrections:
                self.console.print(
                    f"      [dim]Attempt {corr.attempt}:[/dim] "
                    f"[red]{corr.error.error_type.value}[/red] → "
                    f"[green]{corr.fix_description}[/green]"
                )

    def _display_correction_summary(
        self, result: PipelineResult, verbose: bool = False
    ) -> None:
        """Display summary of all corrections made."""
        corrected_queries = result.queries_needing_correction

        if not corrected_queries:
            return

        self.console.print("\n[bold cyan]Correction Summary[/bold cyan]")
        self.console.print(
            f"[dim]{len(corrected_queries)} query(ies) required correction[/dim]\n"
        )

        for qr in corrected_queries:
            status = "[green]✓ SUCCEEDED[/green]" if qr.success else "[red]✗ FAILED[/red]"
            self.console.print(
                f"[bold]{qr.query_type.title()}:[/bold] {qr.item_name} - {status}"
            )

            # Show correction steps
            for i, corr in enumerate(qr.corrections, 1):
                self.console.print(
                    f"  Step {i}: [red]{corr.error.error_type.value}[/red]"
                )
                if verbose:
                    self.console.print(f"    [dim]Query: {corr.error.original_query}[/dim]")
                self.console.print(f"    [dim]Error: {corr.error.message}[/dim]")
                self.console.print(f"    [green]Fix: {corr.fix_description}[/green]")

            # Show final state
            if qr.success:
                self.console.print(f"  [green]Final: Inserted successfully[/green]")
                if verbose and qr.final_query:
                    self.console.print(f"    [dim]{qr.final_query}[/dim]")
            else:
                self.console.print(f"  [red]Final: {qr.final_error.message if qr.final_error else 'Unknown error'}[/red]")

            self.console.print()

    def process(
        self,
        text: str,
        max_corrections: Optional[int] = None,
        dry_run: bool = False,
        verbose: bool = False,
    ) -> PipelineResult:
        """Process a CTI report through the self-healing pipeline.

        Each query is processed individually with its own correction loop.

        Args:
            text: The unstructured CTI report text.
            max_corrections: Maximum correction attempts per query.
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

        # Stage 2: Insert with per-query self-healing
        result.stage = PipelineStage.INSERTION
        action = "Validating" if dry_run else "Inserting"
        total_queries = len(extraction.entities) + len(extraction.relationships)

        self.console.print(f"\n[bold blue]Stage 2: {action} {total_queries} queries...[/bold blue]")

        # Process entities
        if extraction.entities:
            self.console.print(f"\n[bold]Entities ({len(extraction.entities)}):[/bold]")

        entities_inserted = 0
        for idx, entity in enumerate(extraction.entities, 1):
            query_result = self._process_single_entity(
                entity=entity,
                extraction=extraction,
                index=idx,
                total=len(extraction.entities),
                max_corrections=max_corrections,
                dry_run=dry_run,
                verbose=verbose,
            )
            result.query_results.append(query_result)

            if query_result.success:
                entities_inserted += 1
                # Update the entity in extraction if it was corrected
                if query_result.needed_correction:
                    extraction.entities[idx - 1] = self._find_corrected_entity(
                        entity, query_result
                    ) or entity
            else:
                result.errors.append(query_result.final_error or ValidationError(
                    error_type="unknown",
                    message="Unknown error",
                    original_query=query_result.original_query,
                    suggestion="",
                    details={},
                ))

            self._display_query_progress(query_result, verbose)

        # Process relationships
        if extraction.relationships:
            self.console.print(f"\n[bold]Relationships ({len(extraction.relationships)}):[/bold]")

        relationships_inserted = 0
        for idx, rel in enumerate(extraction.relationships, 1):
            query_result = self._process_single_relationship(
                rel=rel,
                extraction=extraction,
                index=idx,
                total=len(extraction.relationships),
                max_corrections=max_corrections,
                dry_run=dry_run,
                verbose=verbose,
            )
            result.query_results.append(query_result)

            if query_result.success:
                relationships_inserted += 1
            else:
                if query_result.final_error:
                    result.errors.append(query_result.final_error)

            self._display_query_progress(query_result, verbose)

        # Final summary
        result.entities_inserted = entities_inserted
        result.relationships_inserted = relationships_inserted
        result.execution_time_ms = (time.time() - start_time) * 1000

        # Determine overall success
        total_succeeded = entities_inserted + relationships_inserted
        if total_succeeded == total_queries:
            result.stage = PipelineStage.COMPLETE
            result.success = True
            status = "[yellow]validated[/yellow]" if dry_run else "[green]inserted[/green]"
            self.console.print(f"\n[green]✓ All {total_queries} queries {status} successfully.[/green]")
        elif total_succeeded > 0:
            result.stage = PipelineStage.COMPLETE
            result.success = True  # Partial success
            failed = total_queries - total_succeeded
            self.console.print(
                f"\n[yellow]⚠ {total_succeeded}/{total_queries} queries succeeded, "
                f"{failed} failed.[/yellow]"
            )
        else:
            result.stage = PipelineStage.FAILED
            self.console.print(f"\n[red]✗ All queries failed.[/red]")

        # Show correction summary
        if result.queries_needing_correction:
            self._display_correction_summary(result, verbose)

        result.extraction = extraction
        return result

    def _process_single_entity(
        self,
        entity: ExtractedEntity,
        extraction: CTIExtraction,
        index: int,
        total: int,
        max_corrections: int,
        dry_run: bool,
        verbose: bool,
    ) -> QueryResult:
        """Process a single entity with correction loop."""
        display_name = self._get_entity_display_name(entity)
        cti_entity = CTIEntity(
            type=entity.type,
            stix_id=entity.stix_id,
            attributes=entity.model_dump(exclude_none=True, exclude={"type", "stix_id"}),
        )
        original_query = self.query_builder.build_entity_upsert(cti_entity)

        query_result = QueryResult(
            query_type="entity",
            item_name=display_name,
            item_index=index,
            total_items=total,
            original_query=original_query,
        )

        current_entity = entity
        current_query = original_query

        for attempt in range(max_corrections + 1):
            query_result.attempts = attempt + 1

            # Try to insert
            validation_result = self._try_single_query(current_query, dry_run=dry_run)

            if validation_result.success:
                query_result.success = True
                query_result.final_query = current_query
                return query_result

            # Failed - try to correct
            error = validation_result.error
            if error is None:
                query_result.final_error = ValidationError(
                    error_type="unknown",
                    message="Unknown validation error",
                    original_query=current_query,
                    suggestion="",
                    details={},
                )
                return query_result

            if attempt >= max_corrections:
                query_result.final_error = error
                return query_result

            # Apply correction
            if verbose:
                self.console.print(
                    f"      [dim]Attempt {attempt + 1}: {error.error_type.value}[/dim]"
                )

            corrected_entity, fix_desc = self._correct_entity(
                current_entity, error, extraction
            )

            # Record the correction
            query_result.corrections.append(QueryCorrection(
                attempt=attempt + 1,
                error=error,
                fix_description=fix_desc,
            ))

            # Rebuild query with corrected entity
            current_entity = corrected_entity
            cti_entity = CTIEntity(
                type=corrected_entity.type,
                stix_id=corrected_entity.stix_id,
                attributes=corrected_entity.model_dump(
                    exclude_none=True, exclude={"type", "stix_id"}
                ),
            )
            current_query = self.query_builder.build_entity_upsert(cti_entity)

        return query_result

    def _process_single_relationship(
        self,
        rel: ExtractedRelationship,
        extraction: CTIExtraction,
        index: int,
        total: int,
        max_corrections: int,
        dry_run: bool,
        verbose: bool,
    ) -> QueryResult:
        """Process a single relationship with correction loop."""
        display_name = self._get_relationship_display_name(rel, extraction)
        rel_type_normalized = rel.type.replace("-", "_")
        source_role, target_role = RELATIONSHIP_ROLES.get(
            rel_type_normalized, ("source", "target")
        )
        cti_rel = CTIRelationship(
            type=rel.type,
            source_ref=rel.source_ref,
            target_ref=rel.target_ref,
            source_role=source_role,
            target_role=target_role,
        )
        original_query = self.query_builder.build_relationship_insert(cti_rel)

        query_result = QueryResult(
            query_type="relationship",
            item_name=display_name,
            item_index=index,
            total_items=total,
            original_query=original_query,
        )

        current_rel = rel
        current_query = original_query

        for attempt in range(max_corrections + 1):
            query_result.attempts = attempt + 1

            # Try to insert
            validation_result = self._try_single_query(current_query, dry_run=dry_run)

            if validation_result.success:
                query_result.success = True
                query_result.final_query = current_query
                return query_result

            # Failed - try to correct
            error = validation_result.error
            if error is None:
                query_result.final_error = ValidationError(
                    error_type="unknown",
                    message="Unknown validation error",
                    original_query=current_query,
                    suggestion="",
                    details={},
                )
                return query_result

            if attempt >= max_corrections:
                query_result.final_error = error
                return query_result

            # Apply correction
            if verbose:
                self.console.print(
                    f"      [dim]Attempt {attempt + 1}: {error.error_type.value}[/dim]"
                )

            corrected_rel, fix_desc = self._correct_relationship(
                current_rel, error, extraction
            )

            # Record the correction
            query_result.corrections.append(QueryCorrection(
                attempt=attempt + 1,
                error=error,
                fix_description=fix_desc,
            ))

            # Rebuild query with corrected relationship
            current_rel = corrected_rel
            corrected_rel_type = corrected_rel.type.replace("-", "_")
            corrected_source_role, corrected_target_role = RELATIONSHIP_ROLES.get(
                corrected_rel_type, ("source", "target")
            )
            cti_rel = CTIRelationship(
                type=corrected_rel.type,
                source_ref=corrected_rel.source_ref,
                target_ref=corrected_rel.target_ref,
                source_role=corrected_source_role,
                target_role=corrected_target_role,
            )
            current_query = self.query_builder.build_relationship_insert(cti_rel)

        return query_result

    def _find_corrected_entity(
        self, original: ExtractedEntity, query_result: QueryResult
    ) -> Optional[ExtractedEntity]:
        """Find the final corrected entity from query result."""
        # This would require storing the corrected entity in QueryResult
        # For now, return None and let the caller handle it
        return None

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
            max_corrections: Maximum correction attempts per query.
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
                "for LLM-generated CTI data, catching and correcting structural errors.\n\n"
                "Each query is processed individually with its own correction loop.",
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
        self.console.print("\n" + "=" * 70)
        self.console.print("[bold]Demo Summary[/bold]\n")

        summary_table = Table()
        summary_table.add_column("Report", style="cyan")
        summary_table.add_column("Status", style="bold")
        summary_table.add_column("Queries")
        summary_table.add_column("Corrected")
        summary_table.add_column("Failed")

        for name, result in results:
            status = "[green]Success" if result.success else "[red]Failed"
            total = len(result.query_results)
            corrected = len(result.queries_needing_correction)
            failed = len(result.failed_queries)

            summary_table.add_row(
                name,
                status,
                str(total),
                str(corrected) if corrected > 0 else "-",
                str(failed) if failed > 0 else "-",
            )

        self.console.print(summary_table)

        # Show correction details for reports that had corrections
        reports_with_corrections = [
            (n, r) for n, r in results if r.queries_needing_correction
        ]

        if reports_with_corrections:
            self.console.print("\n" + "=" * 70)
            self.console.print("[bold]Correction Details[/bold]")
            self.console.print(
                "[dim]Shows how TypeDB errors guided corrections for each query[/dim]\n"
            )

            for name, result in reports_with_corrections:
                self.console.print(f"\n[bold cyan]{name}[/bold cyan]")
                self._display_correction_summary(result, verbose=verbose)

    # Legacy method for backwards compatibility
    @property
    def correction_attempts(self) -> list[CorrectionAttempt]:
        """Legacy property for backwards compatibility."""
        return []
