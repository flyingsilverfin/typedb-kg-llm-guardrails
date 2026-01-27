"""Schema validator for executing queries and parsing TypeDB errors."""

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional

from typedb.driver import TransactionType
from typedb.common.exception import TypeDBDriverException

from src.typedb.client import TypeDBClient
from src.typedb.query_builder import CTIEntity, CTIRelationship, QueryBuilder


class ValidationErrorType(str, Enum):
    """Types of validation errors from TypeDB."""

    INVALID_TYPE = "invalid_type"
    INVALID_ROLE_PLAYER = "invalid_role_player"
    MISSING_REQUIRED = "missing_required"
    INVALID_VALUE = "invalid_value"
    CARDINALITY_VIOLATION = "cardinality_violation"
    ENTITY_NOT_FOUND = "entity_not_found"
    DUPLICATE_KEY = "duplicate_key"
    SCHEMA_VIOLATION = "schema_violation"
    UNKNOWN = "unknown"


@dataclass
class ValidationError:
    """Structured representation of a TypeDB validation error."""

    error_type: ValidationErrorType
    message: str
    original_query: str
    suggestion: str
    details: dict[str, Any]

    def to_llm_feedback(self) -> str:
        """Format the error for LLM consumption.

        Returns:
            A human-readable error message for the LLM to understand and fix.
        """
        feedback = f"""## Schema Validation Error

**Error Type:** {self.error_type.value}

**Error Message:** {self.message}

**Failed Query:**
```typeql
{self.original_query}
```

Check the schema documentation to understand which entity types, attributes, and relationship roles are valid. Compare the failed query against the schema constraints to identify what needs to be corrected in your extraction.
"""
        if self.details:
            feedback += "\n**Extracted Details:**\n"
            for key, value in self.details.items():
                feedback += f"- {key}: {value}\n"

        return feedback


@dataclass
class ValidationResult:
    """Result of a validation attempt."""

    success: bool
    query: str
    error: Optional[ValidationError] = None

    @property
    def failed(self) -> bool:
        """Check if validation failed."""
        return not self.success


class SchemaValidator:
    """Validates CTI data against the TypeDB schema."""

    # Patterns for parsing TypeDB error messages
    ERROR_PATTERNS = {
        ValidationErrorType.INVALID_ROLE_PLAYER: [
            r"type '([^']+)' cannot play role '([^']+)'",
            r"'([^']+)' is not allowed to play '([^']+)'",
            r"Invalid role player.*'([^']+)'.*role '([^']+)'",
        ],
        ValidationErrorType.INVALID_TYPE: [
            r"type '([^']+)' does not exist",
            r"Unknown type '([^']+)'",
            r"'([^']+)' is not a valid type",
        ],
        ValidationErrorType.MISSING_REQUIRED: [
            r"missing required attribute '([^']+)'",
            r"attribute '([^']+)' is required",
            r"'([^']+)' must be provided",
        ],
        ValidationErrorType.INVALID_VALUE: [
            r"invalid value '([^']+)' for attribute '([^']+)'",
            r"'([^']+)' is not a valid value for '([^']+)'",
            r"value '([^']+)' does not match.*'([^']+)'",
        ],
        ValidationErrorType.CARDINALITY_VIOLATION: [
            r"cardinality.*'([^']+)'.*exceeded",
            r"'([^']+)' can only have.*instances",
        ],
        ValidationErrorType.ENTITY_NOT_FOUND: [
            r"no.*found.*stix-id '([^']+)'",
            r"entity.*'([^']+)'.*does not exist",
            r"match.*returned no results",
        ],
        ValidationErrorType.DUPLICATE_KEY: [
            r"duplicate.*key.*'([^']+)'",
            r"'([^']+)' already exists",
        ],
        ValidationErrorType.SCHEMA_VIOLATION: [
            # TypeDB 3.x type inference errors for invalid attribute ownership
            r"Type-inference was unable to find compatible types.*'has' constraint",
            r"\[INF11\].*'has' constraint",
            # Invalid attribute for entity type
            r"has (\w+).*$",
        ],
    }

    # Suggestions for each error type
    ERROR_SUGGESTIONS = {
        ValidationErrorType.INVALID_ROLE_PLAYER: (
            "Check the schema documentation for valid relationship participants. "
            "Only specific entity types can play certain roles. For example, "
            "only 'threat-actor' can play the 'author' role in 'authored-by' relationships."
        ),
        ValidationErrorType.INVALID_TYPE: (
            "Use only entity types defined in the schema: threat-actor, malware, "
            "campaign, attack-pattern, indicator, infrastructure, vulnerability, "
            "identity, course-of-action, location, ip-address, domain, url, file-hash, email."
        ),
        ValidationErrorType.MISSING_REQUIRED: (
            "Ensure all required attributes are provided. Check the schema documentation "
            "for required fields marked with 'REQUIRED'."
        ),
        ValidationErrorType.INVALID_VALUE: (
            "Use only values from the defined enums. Check the schema documentation "
            "for valid values for each attribute."
        ),
        ValidationErrorType.CARDINALITY_VIOLATION: (
            "Some attributes can only have one value. Check if you're providing "
            "multiple values for a single-valued attribute."
        ),
        ValidationErrorType.ENTITY_NOT_FOUND: (
            "The referenced entity does not exist. Make sure to insert entities "
            "before creating relationships that reference them."
        ),
        ValidationErrorType.DUPLICATE_KEY: (
            "An entity with this stix-id already exists. Use a unique ID or "
            "update the existing entity instead."
        ),
        ValidationErrorType.SCHEMA_VIOLATION: (
            "The query violates schema constraints. The entity type does not support "
            "the specified attribute. Check which attributes are valid for each entity type: "
            "e.g., 'valid_from' is only for indicators, 'objective' is only for campaigns, "
            "'malware_type' is only for malware. Remove invalid attributes from the entity."
        ),
        ValidationErrorType.UNKNOWN: (
            "An unexpected error occurred. Review the query syntax and ensure "
            "it follows TypeQL conventions."
        ),
    }

    def __init__(self, client: TypeDBClient):
        """Initialize the validator.

        Args:
            client: TypeDB client for executing queries.
        """
        self.client = client
        self.query_builder = QueryBuilder()

    def _parse_error(self, error_message: str, query: str) -> ValidationError:
        """Parse a TypeDB error message into a structured error.

        Args:
            error_message: The raw error message from TypeDB.
            query: The query that caused the error.

        Returns:
            A structured ValidationError.
        """
        error_lower = error_message.lower()
        details = {}

        # Try to match error patterns
        for error_type, patterns in self.ERROR_PATTERNS.items():
            for pattern in patterns:
                match = re.search(pattern, error_message, re.IGNORECASE)
                if match:
                    groups = match.groups()
                    if error_type == ValidationErrorType.INVALID_ROLE_PLAYER:
                        details["entity_type"] = groups[0] if len(groups) > 0 else None
                        details["role"] = groups[1] if len(groups) > 1 else None
                    elif error_type == ValidationErrorType.INVALID_TYPE:
                        details["type"] = groups[0] if len(groups) > 0 else None
                    elif error_type == ValidationErrorType.MISSING_REQUIRED:
                        details["attribute"] = groups[0] if len(groups) > 0 else None
                    elif error_type == ValidationErrorType.INVALID_VALUE:
                        details["value"] = groups[0] if len(groups) > 0 else None
                        details["attribute"] = groups[1] if len(groups) > 1 else None
                    elif error_type == ValidationErrorType.SCHEMA_VIOLATION:
                        # Extract problematic attribute from TypeDB 3.x error
                        # Look for patterns like "--> $e1 has attribute_name value"
                        attr_match = re.search(r"-->.*has (\w+)", error_message)
                        if attr_match:
                            details["problematic_attribute"] = attr_match.group(1)
                        # Try to extract entity type from "isa entity_type"
                        entity_match = re.search(r"isa (\w+)", query)
                        if entity_match:
                            details["entity_type"] = entity_match.group(1)

                    return ValidationError(
                        error_type=error_type,
                        message=error_message,
                        original_query=query,
                        suggestion=self.ERROR_SUGGESTIONS[error_type],
                        details=details,
                    )

        # Default to schema violation or unknown
        if "schema" in error_lower or "type" in error_lower or "inf11" in error_lower:
            error_type = ValidationErrorType.SCHEMA_VIOLATION
            # Extract details for type inference errors
            attr_match = re.search(r"-->.*has (\w+)", error_message)
            if attr_match:
                details["problematic_attribute"] = attr_match.group(1)
            entity_match = re.search(r"isa (\w+)", query)
            if entity_match:
                details["entity_type"] = entity_match.group(1)
        else:
            error_type = ValidationErrorType.UNKNOWN

        return ValidationError(
            error_type=error_type,
            message=error_message,
            original_query=query,
            suggestion=self.ERROR_SUGGESTIONS[error_type],
            details=details,
        )

    def validate_query(self, query: str, dry_run: bool = False) -> ValidationResult:
        """Validate and optionally execute a TypeQL query.

        Args:
            query: The TypeQL query to validate.
            dry_run: If True, only validate syntax without executing.

        Returns:
            ValidationResult indicating success or failure with error details.
        """
        try:
            if dry_run:
                # For dry run, use raw transaction API to avoid auto-commit
                # Execute query, then close without committing (rollback)
                tx = self.client.driver.transaction(
                    self.client.config.database,
                    TransactionType.WRITE
                )
                try:
                    tx.query(query).resolve()
                finally:
                    # Always close without commit for dry run
                    if tx.is_open():
                        tx.close()
            else:
                # Execute for real - context manager auto-commits
                with self.client.write_transaction() as tx:
                    tx.query(query).resolve()

            return ValidationResult(success=True, query=query)

        except TypeDBDriverException as e:
            error = self._parse_error(str(e), query)
            return ValidationResult(success=False, query=query, error=error)

        except Exception as e:
            error = ValidationError(
                error_type=ValidationErrorType.UNKNOWN,
                message=str(e),
                original_query=query,
                suggestion=self.ERROR_SUGGESTIONS[ValidationErrorType.UNKNOWN],
                details={"exception_type": type(e).__name__},
            )
            return ValidationResult(success=False, query=query, error=error)

    def validate_entity(
        self, entity: CTIEntity, dry_run: bool = False
    ) -> ValidationResult:
        """Validate and insert an entity.

        Args:
            entity: The entity to validate.
            dry_run: If True, only validate without inserting.

        Returns:
            ValidationResult indicating success or failure.
        """
        query = self.query_builder.build_entity_upsert(entity)
        return self.validate_query(query, dry_run=dry_run)

    def validate_relationship(
        self, relationship: CTIRelationship, dry_run: bool = False
    ) -> ValidationResult:
        """Validate and insert a relationship.

        Args:
            relationship: The relationship to validate.
            dry_run: If True, only validate without inserting.

        Returns:
            ValidationResult indicating success or failure.
        """
        query = self.query_builder.build_relationship_insert(relationship)
        return self.validate_query(query, dry_run=dry_run)

    def validate_extraction(
        self,
        entities: list[CTIEntity],
        relationships: list[CTIRelationship],
        dry_run: bool = False,
    ) -> list[ValidationResult]:
        """Validate a complete extraction (entities + relationships).

        Entities are validated first, then relationships.

        Args:
            entities: List of entities to validate.
            relationships: List of relationships to validate.
            dry_run: If True, only validate without inserting.

        Returns:
            List of ValidationResults for each query.
        """
        results = []

        # Validate entities first
        for entity in entities:
            result = self.validate_entity(entity, dry_run=dry_run)
            results.append(result)
            if result.failed and not dry_run:
                # Stop on first error if not dry run
                break

        # Only validate relationships if all entities succeeded
        if all(r.success for r in results):
            for relationship in relationships:
                result = self.validate_relationship(relationship, dry_run=dry_run)
                results.append(result)
                if result.failed and not dry_run:
                    break

        return results

    def get_validation_summary(
        self, results: list[ValidationResult]
    ) -> dict[str, Any]:
        """Generate a summary of validation results.

        Args:
            results: List of validation results.

        Returns:
            Summary dictionary with counts and error details.
        """
        successful = [r for r in results if r.success]
        failed = [r for r in results if r.failed]

        summary = {
            "total": len(results),
            "successful": len(successful),
            "failed": len(failed),
            "success_rate": len(successful) / len(results) if results else 0,
            "errors": [],
        }

        for result in failed:
            if result.error:
                summary["errors"].append({
                    "type": result.error.error_type.value,
                    "message": result.error.message,
                    "suggestion": result.error.suggestion,
                })

        return summary
