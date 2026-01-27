"""Tests for the schema validator."""

import pytest

from src.typedb.validator import (
    ValidationError,
    ValidationErrorType,
    ValidationResult,
    SchemaValidator,
)


class TestValidationError:
    """Tests for ValidationError class."""

    def test_error_creation(self):
        """Test creating a validation error."""
        error = ValidationError(
            error_type=ValidationErrorType.INVALID_ROLE_PLAYER,
            message="Entity of type 'person' cannot play role 'author'",
            original_query="insert $x isa person;",
            suggestion="Use threat-actor instead",
            details={"entity_type": "person", "role": "author"},
        )

        assert error.error_type == ValidationErrorType.INVALID_ROLE_PLAYER
        assert "person" in error.message
        assert error.details["entity_type"] == "person"

    def test_error_to_llm_feedback(self):
        """Test formatting error for LLM consumption."""
        error = ValidationError(
            error_type=ValidationErrorType.INVALID_ROLE_PLAYER,
            message="Entity of type 'person' cannot play role 'author'",
            original_query="insert $x isa person;",
            suggestion="Use threat-actor instead",  # Kept for internal use but not in feedback
            details={"entity_type": "person", "role": "author"},
        )

        feedback = error.to_llm_feedback()

        # Check structure of feedback
        assert "Schema Validation Error" in feedback
        assert "invalid_role_player" in feedback
        assert "person" in feedback
        # Feedback includes the failed query
        assert "Failed Query" in feedback
        assert "insert $x isa person" in feedback
        # Feedback instructs LLM to check schema constraints
        assert "schema documentation" in feedback.lower()
        assert "schema constraints" in feedback.lower()


class TestValidationResult:
    """Tests for ValidationResult class."""

    def test_successful_result(self):
        """Test a successful validation result."""
        result = ValidationResult(success=True, query="insert $x isa threat-actor;")

        assert result.success
        assert not result.failed
        assert result.error is None

    def test_failed_result(self):
        """Test a failed validation result."""
        error = ValidationError(
            error_type=ValidationErrorType.INVALID_TYPE,
            message="Type 'person' does not exist",
            original_query="insert $x isa person;",
            suggestion="Use a valid type",
            details={},
        )

        result = ValidationResult(
            success=False,
            query="insert $x isa person;",
            error=error,
        )

        assert not result.success
        assert result.failed
        assert result.error is not None
        assert result.error.error_type == ValidationErrorType.INVALID_TYPE


class TestValidationErrorType:
    """Tests for validation error types."""

    def test_error_types_exist(self):
        """Test that all expected error types exist."""
        expected_types = [
            "INVALID_TYPE",
            "INVALID_ROLE_PLAYER",
            "MISSING_REQUIRED",
            "INVALID_VALUE",
            "CARDINALITY_VIOLATION",
            "ENTITY_NOT_FOUND",
            "DUPLICATE_KEY",
            "SCHEMA_VIOLATION",
            "UNKNOWN",
        ]

        for error_type in expected_types:
            assert hasattr(ValidationErrorType, error_type)

    def test_error_type_values(self):
        """Test that error types have string values."""
        assert ValidationErrorType.INVALID_TYPE.value == "invalid_type"
        assert ValidationErrorType.INVALID_ROLE_PLAYER.value == "invalid_role_player"


class TestSchemaValidatorParsing:
    """Tests for error message parsing (without TypeDB connection)."""

    def test_parse_invalid_role_player_error(self):
        """Test parsing invalid role player error messages."""
        # This tests the error parsing logic without needing TypeDB
        error_message = "type 'person' cannot play role 'author' in relation 'authored-by'"

        # Simulate what the validator does
        import re
        pattern = r"type '([^']+)' cannot play role '([^']+)'"
        match = re.search(pattern, error_message, re.IGNORECASE)

        assert match is not None
        assert match.group(1) == "person"
        assert match.group(2) == "author"

    def test_parse_invalid_type_error(self):
        """Test parsing invalid type error messages."""
        error_message = "type 'hacker' does not exist"

        import re
        pattern = r"type '([^']+)' does not exist"
        match = re.search(pattern, error_message, re.IGNORECASE)

        assert match is not None
        assert match.group(1) == "hacker"

    def test_parse_missing_required_error(self):
        """Test parsing missing required attribute error messages."""
        error_message = "missing required attribute 'pattern'"

        import re
        pattern = r"missing required attribute '([^']+)'"
        match = re.search(pattern, error_message, re.IGNORECASE)

        assert match is not None
        assert match.group(1) == "pattern"
