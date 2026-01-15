"""Tests for the self-healing pipeline."""

import pytest

from src.pipeline.self_healing import (
    CorrectionAttempt,
    PipelineResult,
    PipelineStage,
)
from src.typedb.validator import ValidationError, ValidationErrorType


class TestPipelineStage:
    """Tests for pipeline stages."""

    def test_all_stages_exist(self):
        """Test that all expected stages are defined."""
        expected_stages = [
            "EXTRACTION",
            "VALIDATION",
            "CORRECTION",
            "INSERTION",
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


class TestCorrectionAttempt:
    """Tests for correction attempt records."""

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

    def test_result_with_corrections(self):
        """Test result with correction attempts."""
        error = ValidationError(
            error_type=ValidationErrorType.INVALID_ROLE_PLAYER,
            message="Invalid role",
            original_query="query",
            suggestion="Fix role",
            details={},
        )

        correction = CorrectionAttempt(
            attempt_number=1,
            error=error,
            original_extraction={"entities": []},
            corrected_extraction={"entities": []},
            success=True,
        )

        result = PipelineResult(
            stage=PipelineStage.COMPLETE,
            success=True,
            correction_attempts=[correction],
        )

        summary = result.summary()
        assert summary["correction_attempts"] == 1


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
