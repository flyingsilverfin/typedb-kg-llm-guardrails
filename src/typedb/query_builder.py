"""Query builder for converting structured CTI data to TypeQL statements."""

import uuid
from dataclasses import dataclass, field
from typing import Any, Optional


def generate_stix_id(entity_type: str) -> str:
    """Generate a STIX-style ID for an entity.

    Args:
        entity_type: The type of entity (e.g., 'threat-actor', 'malware').

    Returns:
        A STIX-style ID like 'threat-actor--a1b2c3d4-...'
    """
    return f"{entity_type}--{uuid.uuid4()}"


def escape_string(value: str) -> str:
    """Escape a string for TypeQL.

    Args:
        value: The string to escape.

    Returns:
        Escaped string safe for TypeQL queries.
    """
    # Escape backslashes first, then quotes
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


@dataclass
class CTIEntity:
    """Represents a CTI entity to be inserted into TypeDB."""

    type: str
    stix_id: str
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        # Normalize type name (convert hyphens to underscores for TypeDB 3.x)
        self.type = self.type.replace("-", "_")

        # Generate ID if not provided
        if not self.stix_id:
            self.stix_id = generate_stix_id(self.type)


@dataclass
class CTIRelationship:
    """Represents a CTI relationship to be inserted into TypeDB."""

    type: str
    source_ref: str
    target_ref: str
    source_role: str
    target_role: str
    attributes: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        self.type = self.type.replace("-", "_")


# Mapping of relationship types to their role names (source_role, target_role)
# Consider the semantic direction: "X relation-type Y" means X is source, Y is target
# For "authored-by", "X authored-by Y" means X (creation) was authored by Y (author)
RELATIONSHIP_ROLES = {
    "attributed_to": ("attributed_activity", "attribution_target"),
    "authored_by": ("creation", "author"),  # malware (creation) authored-by threat_actor (author)
    "uses": ("user", "tool_used"),
    "targets": ("attacker", "target"),
    "indicates": ("evidence", "indicated_threat"),
    "delivers": ("delivery_method", "payload"),
    "drops": ("dropper", "dropped_item"),
    "communicates_with": ("communicator", "communication_target"),
    "exploits": ("exploiter", "exploited_weakness"),
    "variant_of": ("variant", "original"),
    "hosts": ("host", "hosted_content"),
    "operates": ("operator", "operated_infrastructure"),
    "resolves_to": ("resolved_name", "resolution_target"),
    "based_on": ("derived_indicator", "observable_basis"),
    "compromises": ("compromiser", "compromised_target"),
    "impersonates": ("impersonator", "impersonated"),
    "located_in": ("located_entity", "loc"),
    "mitigates": ("mitigation", "mitigated_threat"),
    "remediates": ("remediation", "remediated_vulnerability"),
}


class QueryBuilder:
    """Builds TypeQL queries from CTI data structures."""

    # Mapping of entity types to their TypeDB type names
    ENTITY_TYPE_MAP = {
        "threat_actor": "threat_actor",
        "threat-actor": "threat_actor",
        "malware": "malware",
        "campaign": "campaign",
        "attack_pattern": "attack_pattern",
        "attack-pattern": "attack_pattern",
        "indicator": "indicator",
        "infrastructure": "infrastructure",
        "vulnerability": "vulnerability",
        "identity": "identity",
        "course_of_action": "course_of_action",
        "course-of-action": "course_of_action",
        "location": "location",
        "ip_address": "ip_address",
        "ip-address": "ip_address",
        "domain": "domain",
        "url": "url",
        "file_hash": "file_hash",
        "file-hash": "file_hash",
        "email": "email",
    }

    # Attributes that should be quoted in TypeQL
    STRING_ATTRIBUTES = {
        "stix_id", "name", "description", "alias_name", "pattern", "pattern_type",
        "threat_actor_type", "sophistication", "resource_level", "primary_motivation",
        "malware_type", "architecture", "capability", "objective",
        "kill_chain_phase", "infrastructure_type", "indicator_type",
        "cve_id", "ipv4_address", "ipv6_address", "domain_name", "url_value",
        "file_hash_md5", "file_hash_sha1", "file_hash_sha256", "email_address",
    }

    # Attributes that are datetime type
    DATETIME_ATTRIBUTES = {
        "created", "modified", "first_seen", "last_seen",
        "valid_from", "valid_until",
    }

    # Attributes that are numeric
    NUMERIC_ATTRIBUTES = {
        "confidence", "cvss_score",
    }

    # Attributes that are boolean
    BOOLEAN_ATTRIBUTES = {
        "is_family",
    }

    def __init__(self):
        """Initialize the query builder."""
        self._var_counter = 0

    def _next_var(self, prefix: str = "x") -> str:
        """Generate a unique variable name."""
        self._var_counter += 1
        return f"${prefix}{self._var_counter}"

    def _format_attribute_value(self, attr_name: str, value: Any) -> str:
        """Format an attribute value for TypeQL.

        Args:
            attr_name: The attribute name.
            value: The attribute value.

        Returns:
            Formatted value string for TypeQL.
        """
        # Normalize attribute name (hyphens to underscores for TypeDB 3.x)
        attr_name = attr_name.replace("-", "_")

        if attr_name in self.STRING_ATTRIBUTES:
            return f'"{escape_string(str(value))}"'
        elif attr_name in self.DATETIME_ATTRIBUTES:
            # Assume ISO format datetime string
            return f'{value}'
        elif attr_name in self.BOOLEAN_ATTRIBUTES:
            return str(value).lower()
        elif attr_name in self.NUMERIC_ATTRIBUTES:
            return str(value)
        else:
            # Default to string if unknown
            return f'"{escape_string(str(value))}"'

    def build_entity_insert(self, entity: CTIEntity) -> str:
        """Build a TypeQL insert query for an entity.

        Args:
            entity: The entity to insert.

        Returns:
            TypeQL insert query string.
        """
        var = self._next_var("e")
        type_name = self.ENTITY_TYPE_MAP.get(entity.type, entity.type)

        lines = [f"insert {var} isa {type_name},"]

        # Add stix_id as key
        lines.append(f'  has stix_id "{escape_string(entity.stix_id)}",')

        # Add other attributes
        attrs = []
        for attr_name, value in entity.attributes.items():
            if value is None:
                continue

            # Normalize attribute name (hyphens to underscores for TypeDB 3.x)
            attr_name_normalized = attr_name.replace("-", "_")

            # Handle list attributes (multiple values)
            if isinstance(value, list):
                for v in value:
                    formatted_value = self._format_attribute_value(attr_name_normalized, v)
                    attrs.append(f"  has {attr_name_normalized} {formatted_value}")
            else:
                formatted_value = self._format_attribute_value(attr_name_normalized, value)
                attrs.append(f"  has {attr_name_normalized} {formatted_value}")

        if attrs:
            lines.append(",\n".join(attrs) + ";")
        else:
            # Remove trailing comma from last line and add semicolon
            lines[-1] = lines[-1].rstrip(",") + ";"

        return "\n".join(lines)

    def build_relationship_insert(
        self,
        relationship: CTIRelationship,
        source_var: Optional[str] = None,
        target_var: Optional[str] = None,
    ) -> str:
        """Build a TypeQL insert query for a relationship.

        This assumes the entities already exist and matches them by stix-id.

        Args:
            relationship: The relationship to insert.
            source_var: Optional variable name for source entity.
            target_var: Optional variable name for target entity.

        Returns:
            TypeQL insert query string.
        """
        source_var = source_var or self._next_var("src")
        target_var = target_var or self._next_var("tgt")
        rel_var = self._next_var("rel")

        type_name = relationship.type

        # Extract entity types from STIX IDs (format: type--uuid)
        source_type = relationship.source_ref.split("--")[0].replace("-", "_") if "--" in relationship.source_ref else "entity"
        target_type = relationship.target_ref.split("--")[0].replace("-", "_") if "--" in relationship.target_ref else "entity"

        lines = ["match"]
        lines.append(f'  {source_var} isa {source_type}, has stix_id "{escape_string(relationship.source_ref)}";')
        lines.append(f'  {target_var} isa {target_type}, has stix_id "{escape_string(relationship.target_ref)}";')
        lines.append("insert")
        lines.append(
            f"  ({relationship.source_role}: {source_var}, "
            f"{relationship.target_role}: {target_var}) isa {type_name};"
        )

        return "\n".join(lines)

    def build_entity_upsert(self, entity: CTIEntity) -> str:
        """Build a TypeQL put (upsert) query for an entity.

        This will insert if the entity doesn't exist, or update if it does.

        Args:
            entity: The entity to upsert.

        Returns:
            TypeQL put query string.
        """
        var = self._next_var("e")
        type_name = self.ENTITY_TYPE_MAP.get(entity.type, entity.type)

        lines = ["put"]
        lines.append(f"  {var} isa {type_name},")
        lines.append(f'    has stix_id "{escape_string(entity.stix_id)}";')

        # Build insert for additional attributes
        attrs = []
        for attr_name, value in entity.attributes.items():
            if value is None:
                continue

            # Normalize attribute name (hyphens to underscores for TypeDB 3.x)
            attr_name_normalized = attr_name.replace("-", "_")

            if isinstance(value, list):
                for v in value:
                    formatted_value = self._format_attribute_value(attr_name_normalized, v)
                    attrs.append(f"  {var} has {attr_name_normalized} {formatted_value};")
            else:
                formatted_value = self._format_attribute_value(attr_name_normalized, value)
                attrs.append(f"  {var} has {attr_name_normalized} {formatted_value};")

        if attrs:
            lines.append("insert")
            lines.extend(attrs)

        return "\n".join(lines)

    def build_batch_insert(
        self,
        entities: list[CTIEntity],
        relationships: list[CTIRelationship],
    ) -> list[str]:
        """Build a list of TypeQL queries for batch insertion.

        Entities are inserted first (using upsert), then relationships.

        Args:
            entities: List of entities to insert.
            relationships: List of relationships to insert.

        Returns:
            List of TypeQL query strings.
        """
        queries = []

        # Reset counter for consistent variable naming
        self._var_counter = 0

        # Build entity upserts
        for entity in entities:
            queries.append(self.build_entity_upsert(entity))

        # Build relationship inserts
        for relationship in relationships:
            queries.append(self.build_relationship_insert(relationship))

        return queries

    @classmethod
    def from_extraction(cls, extraction: dict[str, Any]) -> tuple[list[CTIEntity], list[CTIRelationship]]:
        """Convert an LLM extraction result to entities and relationships.

        Args:
            extraction: Dictionary with 'entities' and 'relationships' keys.

        Returns:
            Tuple of (entities, relationships).
        """
        entities = []
        relationships = []

        for entity_data in extraction.get("entities", []):
            entity_type = entity_data.get("type", "").replace("-", "_")
            stix_id = entity_data.get("stix_id", "")

            # Extract attributes (everything except type and stix_id)
            attributes = {
                k: v for k, v in entity_data.items()
                if k not in ("type", "stix_id") and v is not None
            }

            # Handle 'aliases' -> 'alias_name' mapping for TypeDB 3.x
            if "aliases" in attributes:
                attributes["alias_name"] = attributes.pop("aliases")

            entities.append(CTIEntity(
                type=entity_type,
                stix_id=stix_id,
                attributes=attributes,
            ))

        for rel_data in extraction.get("relationships", []):
            rel_type = rel_data.get("type", "").replace("-", "_")
            source_ref = rel_data.get("source_ref", "")
            target_ref = rel_data.get("target_ref", "")

            # Look up role names (try both underscore and hyphen versions)
            roles = RELATIONSHIP_ROLES.get(rel_type) or RELATIONSHIP_ROLES.get(rel_type.replace("_", "-"), ("source", "target"))

            relationships.append(CTIRelationship(
                type=rel_type,
                source_ref=source_ref,
                target_ref=target_ref,
                source_role=roles[0],
                target_role=roles[1],
            ))

        return entities, relationships
