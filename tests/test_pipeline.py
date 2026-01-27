"""Tests for the self-healing pipeline."""

import pytest

from src.pipeline.self_healing import (
    CorrectionAttempt,
    PipelineResult,
    PipelineStage,
    QueryCorrection,
    QueryResult,
)
from src.typedb.validator import ValidationError, ValidationErrorType


class TestPipelineStage:
    """Tests for pipeline stages."""

    def test_all_stages_exist(self):
        """Test that all expected stages are defined."""
        expected_stages = [
            "EXTRACTION",
            "INSERTION",
            "CORRECTION",
            "COMPLETE",
            "FAILED",
        ]

        for stage in expected_stages:
            assert hasattr(PipelineStage, stage)

    def test_stage_values(self):
        """Test stage string values."""
        assert PipelineStage.EXTRACTION.value == "extraction"
        assert PipelineStage.COMPLETE.value == "complete"
        assert PipelineStage.FAILED.value == "failed"


class TestQueryCorrection:
    """Tests for query correction records."""

    def test_query_correction_creation(self):
        """Test creating a query correction record."""
        error = ValidationError(
            error_type=ValidationErrorType.INVALID_ROLE_PLAYER,
            message="Test error",
            original_query="test query",
            suggestion="Fix it",
            details={},
        )

        correction = QueryCorrection(
            attempt=1,
            error=error,
            fix_description="Changed type from person to threat_actor",
        )

        assert correction.attempt == 1
        assert correction.error.error_type == ValidationErrorType.INVALID_ROLE_PLAYER
        assert "threat_actor" in correction.fix_description


class TestQueryResult:
    """Tests for query result records."""

    def test_query_result_success(self):
        """Test a successful query result."""
        result = QueryResult(
            query_type="entity",
            item_name="threat_actor 'APT28'",
            item_index=1,
            total_items=5,
            original_query="insert $e isa threat_actor;",
            final_query="insert $e isa threat_actor;",
            success=True,
            attempts=1,
        )

        assert result.success
        assert result.query_type == "entity"
        assert not result.needed_correction
        assert result.attempts == 1

    def test_query_result_with_corrections(self):
        """Test a query result that needed corrections."""
        error = ValidationError(
            error_type=ValidationErrorType.SCHEMA_VIOLATION,
            message="Invalid attribute",
            original_query="insert $e isa threat_actor, has valid_from '2024';",
            suggestion="",
            details={},
        )

        correction = QueryCorrection(
            attempt=1,
            error=error,
            fix_description="Removed invalid attribute 'valid_from'",
        )

        result = QueryResult(
            query_type="entity",
            item_name="threat_actor 'APT28'",
            item_index=1,
            total_items=5,
            original_query="insert $e isa threat_actor, has valid_from '2024';",
            final_query="insert $e isa threat_actor;",
            success=True,
            attempts=2,
            corrections=[correction],
        )

        assert result.success
        assert result.needed_correction
        assert len(result.corrections) == 1
        assert result.attempts == 2

    def test_query_result_failed(self):
        """Test a failed query result."""
        error = ValidationError(
            error_type=ValidationErrorType.INVALID_TYPE,
            message="Type 'person' does not exist",
            original_query="insert $e isa person;",
            suggestion="",
            details={},
        )

        result = QueryResult(
            query_type="entity",
            item_name="person 'John'",
            item_index=1,
            total_items=5,
            original_query="insert $e isa person;",
            success=False,
            attempts=4,
            final_error=error,
        )

        assert not result.success
        assert result.final_error is not None
        assert result.attempts == 4


class TestCorrectionAttempt:
    """Tests for correction attempt records (legacy)."""

    def test_correction_attempt_creation(self):
        """Test creating a correction attempt record."""
        error = ValidationError(
            error_type=ValidationErrorType.INVALID_ROLE_PLAYER,
            message="Test error",
            original_query="test query",
            suggestion="Fix it",
            details={},
        )

        attempt = CorrectionAttempt(
            attempt_number=1,
            error=error,
            original_extraction={"entities": []},
            corrected_extraction={"entities": [{"type": "threat-actor"}]},
            success=True,
        )

        assert attempt.attempt_number == 1
        assert attempt.success
        assert attempt.error.error_type == ValidationErrorType.INVALID_ROLE_PLAYER


class TestPipelineResult:
    """Tests for pipeline results."""

    def test_successful_result(self):
        """Test creating a successful pipeline result."""
        result = PipelineResult(
            stage=PipelineStage.COMPLETE,
            success=True,
            entities_inserted=5,
            relationships_inserted=3,
        )

        assert result.success
        assert result.stage == PipelineStage.COMPLETE
        assert result.entities_inserted == 5
        assert result.relationships_inserted == 3
        assert result.errors == []

    def test_failed_result(self):
        """Test creating a failed pipeline result."""
        error = ValidationError(
            error_type=ValidationErrorType.SCHEMA_VIOLATION,
            message="Schema error",
            original_query="bad query",
            suggestion="Fix schema",
            details={},
        )

        result = PipelineResult(
            stage=PipelineStage.FAILED,
            success=False,
            errors=[error],
        )

        assert not result.success
        assert result.stage == PipelineStage.FAILED
        assert len(result.errors) == 1

    def test_result_summary(self):
        """Test generating result summary."""
        result = PipelineResult(
            stage=PipelineStage.COMPLETE,
            success=True,
            entities_inserted=10,
            relationships_inserted=5,
            execution_time_ms=1500.5,
        )

        summary = result.summary()

        assert summary["stage"] == "complete"
        assert summary["success"] is True
        assert summary["entities_inserted"] == 10
        assert summary["relationships_inserted"] == 5
        assert summary["execution_time_ms"] == 1500.5

    def test_result_with_query_corrections(self):
        """Test result with query results that needed corrections."""
        error = ValidationError(
            error_type=ValidationErrorType.INVALID_ROLE_PLAYER,
            message="Invalid role",
            original_query="query",
            suggestion="Fix role",
            details={},
        )

        correction = QueryCorrection(
            attempt=1,
            error=error,
            fix_description="Changed type",
        )

        query_result = QueryResult(
            query_type="entity",
            item_name="threat_actor 'APT28'",
            item_index=1,
            total_items=1,
            original_query="original query",
            final_query="fixed query",
            success=True,
            attempts=2,
            corrections=[correction],
        )

        result = PipelineResult(
            stage=PipelineStage.COMPLETE,
            success=True,
            query_results=[query_result],
        )

        summary = result.summary()
        assert summary["queries_corrected"] == 1
        assert summary["total_corrections"] == 1
        assert len(result.queries_needing_correction) == 1

    def test_result_properties(self):
        """Test result computed properties."""
        # Create mix of successful, corrected, and failed queries
        success_query = QueryResult(
            query_type="entity",
            item_name="entity1",
            item_index=1,
            total_items=3,
            original_query="q1",
            success=True,
            attempts=1,
        )

        corrected_query = QueryResult(
            query_type="entity",
            item_name="entity2",
            item_index=2,
            total_items=3,
            original_query="q2",
            success=True,
            attempts=2,
            corrections=[QueryCorrection(
                attempt=1,
                error=ValidationError(
                    error_type=ValidationErrorType.SCHEMA_VIOLATION,
                    message="error",
                    original_query="q2",
                    suggestion="",
                    details={},
                ),
                fix_description="fixed",
            )],
        )

        failed_query = QueryResult(
            query_type="entity",
            item_name="entity3",
            item_index=3,
            total_items=3,
            original_query="q3",
            success=False,
            attempts=4,
        )

        result = PipelineResult(
            stage=PipelineStage.COMPLETE,
            success=True,
            query_results=[success_query, corrected_query, failed_query],
        )

        assert result.total_corrections == 1
        assert len(result.queries_needing_correction) == 1
        assert len(result.failed_queries) == 1


class TestPipelineIntegration:
    """Integration tests for pipeline components."""

    def test_extraction_to_entities_conversion(self, sample_extraction):
        """Test converting extraction dict to entities."""
        from src.typedb.query_builder import QueryBuilder

        entities, relationships = QueryBuilder.from_extraction(sample_extraction)

        assert len(entities) == 3
        assert len(relationships) == 2

        # Check entity types (normalized to underscores for TypeDB 3.x)
        entity_types = {e.type for e in entities}
        assert "threat_actor" in entity_types
        assert "malware" in entity_types
        assert "campaign" in entity_types

        # Check relationship types (normalized to underscores for TypeDB 3.x)
        rel_types = {r.type for r in relationships}
        assert "authored_by" in rel_types
        assert "attributed_to" in rel_types

    def test_invalid_extraction_detection(self, invalid_extraction):
        """Test that invalid extractions can be identified."""
        from src.typedb.query_builder import QueryBuilder

        entities, relationships = QueryBuilder.from_extraction(invalid_extraction)

        # Should have a "person" entity (which is invalid)
        person_entities = [e for e in entities if e.type == "person"]
        assert len(person_entities) == 1

        # The relationship should reference the invalid entity
        assert any(
            "person" in r.source_ref for r in relationships
        )
