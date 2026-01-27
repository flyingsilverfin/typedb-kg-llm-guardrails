"""CTI correction chain for fixing schema validation errors."""

import json
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field

from src.config import get_config
from src.llm.extractor import CTIExtraction
from src.llm.providers import LLMProvider, get_llm_provider
from src.typedb.validator import ValidationError


CORRECTION_SYSTEM_PROMPT = """You are a Cyber Threat Intelligence (CTI) data correction specialist. Your task is to fix schema validation errors in CTI extractions.

## SCHEMA DOCUMENTATION

{schema_docs}

## YOUR TASK

You will receive:
1. An original CTI extraction (entities and relationships)
2. A validation error from the database schema
3. The specific constraint that was violated

You must return a CORRECTED extraction that fixes the error while preserving as much of the original data as possible.

## COMMON CORRECTIONS

### Error: Invalid Role Player (e.g., "person cannot play author role")
- **Problem**: A non-threat-actor was used as author of malware
- **Fix**: Convert the entity to a `threat-actor` type, or find the correct threat-actor

### Error: Invalid Type
- **Problem**: An entity type was used that doesn't exist in the schema
- **Fix**: Map to the closest valid type (e.g., "hacker" → "threat-actor", "virus" → "malware")

### Error: Missing Required Attribute
- **Problem**: A required field was not provided
- **Fix**: Add a reasonable default or infer from context

### Error: Invalid Value
- **Problem**: An enum value was used that's not in the allowed list
- **Fix**: Map to the closest valid enum value

### Error: Entity Not Found
- **Problem**: A relationship references an entity that doesn't exist
- **Fix**: Create the missing entity or remove the relationship

### Error: Invalid Attribute (Schema Violation)
- **Problem**: An attribute is not permitted for the entity type
- **Fix**: If a semantically similar attribute exists for that entity type, use it instead. Otherwise, remove the invalid attribute.
- **Examples**:
  - `valid_from` on threat-actor → use `first_seen` instead
  - `valid_from` on malware → use `first_seen` instead
  - `objective` on malware → remove it (only valid for campaigns)
  - `malware_type` on threat-actor → remove it (only valid for malware)

## OUTPUT FORMAT

Return a corrected JSON object with 'entities' and 'relationships' arrays.
Ensure ALL changes address the specific error mentioned.
"""


CORRECTION_USER_PROMPT_TEMPLATE = """## ORIGINAL EXTRACTION

```json
{original_extraction}
```

## VALIDATION ERROR

{error_feedback}

## TASK

1. Review the failed query above and the error message from TypeDB
2. Check the schema documentation to understand the constraints that were violated
3. Identify what in your extraction caused this invalid query to be generated
4. Return a corrected extraction that will produce valid TypeQL

Return the complete corrected extraction with all entities and relationships.
Preserve valid data while fixing the schema violation.
"""


class CTICorrector:
    """Corrects CTI extractions based on schema validation errors."""

    def __init__(
        self,
        provider: Optional[LLMProvider] = None,
        schema_docs_path: Optional[Path] = None,
    ):
        """Initialize the corrector.

        Args:
            provider: LLM provider to use. Creates default if not provided.
            schema_docs_path: Path to schema documentation.
        """
        self.provider = provider or get_llm_provider()
        self.schema_docs_path = schema_docs_path or get_config().schema_docs_path
        self._schema_docs: Optional[str] = None

    @property
    def schema_docs(self) -> str:
        """Load schema documentation."""
        if self._schema_docs is None:
            self._schema_docs = self.schema_docs_path.read_text()
        return self._schema_docs

    def _build_system_prompt(self) -> str:
        """Build the system prompt with schema documentation."""
        return CORRECTION_SYSTEM_PROMPT.format(schema_docs=self.schema_docs)

    def correct(
        self,
        original_extraction: CTIExtraction,
        error: ValidationError,
    ) -> CTIExtraction:
        """Correct an extraction based on a validation error.

        Args:
            original_extraction: The original extraction that failed validation.
            error: The validation error from TypeDB.

        Returns:
            A corrected CTI extraction.
        """
        system_prompt = self._build_system_prompt()

        # Format the original extraction as JSON
        original_json = json.dumps(
            original_extraction.model_dump(exclude_none=True),
            indent=2,
        )

        # Format the error for LLM consumption
        error_feedback = error.to_llm_feedback()

        user_prompt = CORRECTION_USER_PROMPT_TEMPLATE.format(
            original_extraction=original_json,
            error_feedback=error_feedback,
        )

        # Get corrected extraction
        result = self.provider.generate_structured(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            output_schema=CTIExtraction,
        )

        return result

    def apply_simple_fixes(
        self,
        extraction: CTIExtraction,
        error: ValidationError,
    ) -> Optional[CTIExtraction]:
        """Apply simple programmatic fixes for common errors.

        This attempts to fix errors without calling the LLM, for efficiency.

        Args:
            extraction: The original extraction.
            error: The validation error.

        Returns:
            A fixed extraction, or None if LLM correction is needed.
        """
        from src.typedb.validator import ValidationErrorType

        # Try to fix common errors programmatically
        if error.error_type == ValidationErrorType.INVALID_ROLE_PLAYER:
            entity_type = error.details.get("entity_type")
            role = error.details.get("role")

            # If someone tried to use a non-threat-actor as an author
            if role == "author" and entity_type != "threat-actor":
                # Find and convert the entity
                for entity in extraction.entities:
                    if entity.type == entity_type:
                        # Save old ID before modifying
                        old_id = entity.stix_id
                        # Convert to threat-actor
                        entity.type = "threat-actor"
                        entity.stix_id = entity.stix_id.replace(
                            f"{entity_type}--", "threat-actor--"
                        )
                        # Update relationships referencing this entity
                        for rel in extraction.relationships:
                            if rel.source_ref == old_id:
                                rel.source_ref = entity.stix_id
                            if rel.target_ref == old_id:
                                rel.target_ref = entity.stix_id
                        return extraction

        # For other errors, require LLM correction
        return None
