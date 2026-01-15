"""CTI extraction chain for processing unstructured threat intelligence reports."""

import json
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field

from src.config import get_config
from src.llm.providers import LLMProvider, get_llm_provider


class ExtractedEntity(BaseModel):
    """A single extracted CTI entity."""

    type: str = Field(description="Entity type (e.g., 'threat-actor', 'malware')")
    stix_id: str = Field(description="STIX-style ID (e.g., 'threat-actor--uuid')")
    name: Optional[str] = Field(default=None, description="Entity name (required for most entities, optional for IOCs)")
    description: Optional[str] = Field(default=None, description="Entity description")
    aliases: Optional[list[str]] = Field(default=None, description="Alternative names")

    # Type-specific fields (will vary by entity type)
    threat_actor_type: Optional[str] = Field(default=None)
    sophistication: Optional[str] = Field(default=None)
    resource_level: Optional[str] = Field(default=None)
    primary_motivation: Optional[str] = Field(default=None)
    malware_type: Optional[str] = Field(default=None)
    is_family: Optional[bool] = Field(default=None)
    capability: Optional[list[str]] = Field(default=None)
    infrastructure_type: Optional[str] = Field(default=None)
    indicator_type: Optional[str] = Field(default=None)
    pattern: Optional[str] = Field(default=None)
    pattern_type: Optional[str] = Field(default=None)
    valid_from: Optional[str] = Field(default=None)
    cve_id: Optional[str] = Field(default=None)
    cvss_score: Optional[float] = Field(default=None)
    ipv4_address: Optional[str] = Field(default=None)
    domain_name: Optional[str] = Field(default=None)
    url_value: Optional[str] = Field(default=None)
    file_hash_sha256: Optional[str] = Field(default=None)
    file_hash_md5: Optional[str] = Field(default=None)
    email_address: Optional[str] = Field(default=None)


class ExtractedRelationship(BaseModel):
    """A single extracted CTI relationship."""

    type: str = Field(description="Relationship type (e.g., 'attributed-to', 'uses')")
    source_ref: str = Field(description="STIX ID of the source entity")
    target_ref: str = Field(description="STIX ID of the target entity")


class CTIExtraction(BaseModel):
    """Complete CTI extraction result."""

    entities: list[ExtractedEntity] = Field(
        default_factory=list,
        description="List of extracted entities",
    )
    relationships: list[ExtractedRelationship] = Field(
        default_factory=list,
        description="List of extracted relationships",
    )


SYSTEM_PROMPT_TEMPLATE = """You are a Cyber Threat Intelligence (CTI) analyst expert. Your task is to extract structured threat intelligence data from unstructured reports.

## SCHEMA DOCUMENTATION

{schema_docs}

## EXTRACTION RULES

1. **Extract ALL mentioned entities** - threat actors, malware, campaigns, indicators, infrastructure, vulnerabilities, identities (victims)
2. **Extract ALL relationships** between entities - who uses what, who targets whom, what indicates what
3. **Generate unique STIX IDs** for each entity in the format: `{{type}}--{{uuid}}`
4. **Use ONLY types and relationships defined in the schema** - do not invent new types
5. **Normalize names** - use consistent naming (e.g., "APT28" not "apt 28")
6. **Include IOCs** as cyber-observable entities (ip-address, domain, url, file-hash, email)

## CRITICAL CONSTRAINTS

- **Threat actors are NOT persons** - if text mentions a person as a threat, create a `threat-actor` entity
- **Only threat-actors can author malware** - the `authored-by` relationship requires a `threat-actor` as author
- **Check relationship type constraints** before creating relationships
- **Use enum values** from the schema for attributes like threat-actor-type, malware-type, etc.

## OUTPUT FORMAT

Return a JSON object with 'entities' and 'relationships' arrays. Each entity must have at minimum:
- type: the entity type
- stix_id: unique STIX-style identifier
- name: display name

Each relationship must have:
- type: the relationship type
- source_ref: stix_id of the source entity
- target_ref: stix_id of the target entity

Think carefully about which entities and relationships are explicitly or implicitly mentioned in the text.
"""


class CTIExtractor:
    """Extracts structured CTI data from unstructured text."""

    def __init__(
        self,
        provider: Optional[LLMProvider] = None,
        schema_docs_path: Optional[Path] = None,
    ):
        """Initialize the extractor.

        Args:
            provider: LLM provider to use. Creates default if not provided.
            schema_docs_path: Path to schema documentation. Uses config default if not provided.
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
        return SYSTEM_PROMPT_TEMPLATE.format(schema_docs=self.schema_docs)

    def extract(self, text: str) -> CTIExtraction:
        """Extract CTI data from unstructured text.

        Args:
            text: The unstructured threat intelligence text.

        Returns:
            Structured CTI extraction with entities and relationships.
        """
        system_prompt = self._build_system_prompt()

        user_prompt = f"""## THREAT INTELLIGENCE REPORT

{text}

## TASK

Extract all cyber threat intelligence entities and relationships from the above report.
Return a JSON object with 'entities' and 'relationships' arrays.
"""

        # Use structured output
        result = self.provider.generate_structured(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            output_schema=CTIExtraction,
        )

        return result

    def extract_raw(self, text: str) -> dict[str, Any]:
        """Extract CTI data and return as raw dictionary.

        Args:
            text: The unstructured threat intelligence text.

        Returns:
            Dictionary with 'entities' and 'relationships' keys.
        """
        extraction = self.extract(text)
        return extraction.model_dump(exclude_none=True)

    def extract_from_file(self, file_path: Path) -> CTIExtraction:
        """Extract CTI data from a file.

        Args:
            file_path: Path to the text file to process.

        Returns:
            Structured CTI extraction.
        """
        text = file_path.read_text()
        return self.extract(text)
