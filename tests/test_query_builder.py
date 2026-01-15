"""Tests for the TypeQL query builder."""

import pytest

from src.typedb.query_builder import (
    CTIEntity,
    CTIRelationship,
    QueryBuilder,
    RELATIONSHIP_ROLES,
    escape_string,
    generate_stix_id,
)


class TestStixIdGeneration:
    """Tests for STIX ID generation."""

    def test_generate_stix_id_format(self):
        """Test that generated IDs follow STIX format."""
        entity_type = "threat-actor"
        stix_id = generate_stix_id(entity_type)

        assert stix_id.startswith("threat-actor--")
        assert len(stix_id) == len("threat-actor--") + 36  # UUID length

    def test_generate_stix_id_unique(self):
        """Test that generated IDs are unique."""
        ids = [generate_stix_id("malware") for _ in range(100)]
        assert len(ids) == len(set(ids))


class TestEscapeString:
    """Tests for string escaping."""

    def test_escape_quotes(self):
        """Test escaping of quotes."""
        assert escape_string('test"quote') == 'test\\"quote'
        assert escape_string("test'quote") == "test\\'quote"

    def test_escape_backslash(self):
        """Test escaping of backslashes."""
        assert escape_string("test\\path") == "test\\\\path"

    def test_escape_combined(self):
        """Test escaping multiple characters."""
        assert escape_string('test\\path"file') == 'test\\\\path\\"file'


class TestCTIEntity:
    """Tests for CTI entity creation."""

    def test_entity_creation(self):
        """Test basic entity creation."""
        entity = CTIEntity(
            type="threat-actor",
            stix_id="threat-actor--12345678-1234-1234-1234-123456789012",
            attributes={"name": "APT28", "threat_actor_type": "nation-state"},
        )

        # Type is normalized to underscores for TypeDB 3.x
        assert entity.type == "threat_actor"
        assert entity.stix_id.startswith("threat-actor--")
        assert entity.attributes["name"] == "APT28"

    def test_entity_type_normalization(self):
        """Test that hyphens are converted to underscores for TypeDB 3.x."""
        entity = CTIEntity(
            type="threat-actor",
            stix_id="threat-actor--test",
            attributes={},
        )

        assert entity.type == "threat_actor"


class TestCTIRelationship:
    """Tests for CTI relationship creation."""

    def test_relationship_creation(self):
        """Test basic relationship creation."""
        relationship = CTIRelationship(
            type="attributed-to",
            source_ref="campaign--123",
            target_ref="threat-actor--456",
            source_role="attributed_activity",
            target_role="attribution_target",
        )

        # Type is normalized to underscores for TypeDB 3.x
        assert relationship.type == "attributed_to"
        assert relationship.source_ref == "campaign--123"
        assert relationship.target_ref == "threat-actor--456"


class TestQueryBuilder:
    """Tests for TypeQL query building."""

    def setup_method(self):
        """Set up test fixtures."""
        self.builder = QueryBuilder()

    def test_build_entity_insert(self):
        """Test building an entity insert query."""
        entity = CTIEntity(
            type="threat-actor",
            stix_id="threat-actor--12345678-1234-1234-1234-123456789012",
            attributes={"name": "Test Actor", "sophistication": "advanced"},
        )

        query = self.builder.build_entity_insert(entity)

        assert "insert" in query
        assert "isa threat_actor" in query
        assert 'has stix_id "threat-actor--12345678-1234-1234-1234-123456789012"' in query
        assert 'has name "Test Actor"' in query
        assert 'has sophistication "advanced"' in query

    def test_build_entity_with_list_attributes(self):
        """Test building an entity with list attributes."""
        entity = CTIEntity(
            type="threat-actor",
            stix_id="threat-actor--test",
            attributes={
                "name": "Test Actor",
                "alias": ["Alias1", "Alias2"],
            },
        )

        query = self.builder.build_entity_insert(entity)

        assert 'has alias "Alias1"' in query
        assert 'has alias "Alias2"' in query

    def test_build_relationship_insert(self):
        """Test building a relationship insert query."""
        relationship = CTIRelationship(
            type="attributed-to",
            source_ref="campaign--123",
            target_ref="threat-actor--456",
            source_role="attributed_activity",
            target_role="attribution_target",
        )

        query = self.builder.build_relationship_insert(relationship)

        assert "match" in query
        assert 'has stix_id "campaign--123"' in query
        assert 'has stix_id "threat-actor--456"' in query
        assert "insert" in query
        assert "attributed_to" in query
        assert "attributed_activity" in query
        assert "attribution_target" in query

    def test_build_entity_upsert(self):
        """Test building an entity upsert (put) query."""
        entity = CTIEntity(
            type="malware",
            stix_id="malware--test",
            attributes={"name": "TestMalware", "malware_type": "trojan"},
        )

        query = self.builder.build_entity_upsert(entity)

        assert "put" in query
        assert "isa malware" in query
        assert 'has stix_id "malware--test"' in query
        assert "insert" in query
        assert 'has name "TestMalware"' in query

    def test_from_extraction(self):
        """Test converting extraction dict to entities and relationships."""
        extraction = {
            "entities": [
                {
                    "type": "threat-actor",
                    "stix_id": "threat-actor--123",
                    "name": "Test Actor",
                },
                {
                    "type": "malware",
                    "stix_id": "malware--456",
                    "name": "TestMalware",
                },
            ],
            "relationships": [
                {
                    "type": "authored-by",
                    "source_ref": "malware--456",
                    "target_ref": "threat-actor--123",
                },
            ],
        }

        entities, relationships = QueryBuilder.from_extraction(extraction)

        assert len(entities) == 2
        assert len(relationships) == 1

        # Types are normalized to underscores for TypeDB 3.x
        assert entities[0].type == "threat_actor"
        assert entities[0].stix_id == "threat-actor--123"

        # authored_by: source is creation (malware), target is author (threat-actor)
        assert relationships[0].type == "authored_by"
        assert relationships[0].source_role == "creation"
        assert relationships[0].target_role == "author"


class TestRelationshipRoles:
    """Tests for relationship role mapping."""

    def test_all_relationships_have_roles(self):
        """Test that common relationships have role mappings."""
        # Relationship types use underscores in TypeDB 3.x
        expected_relationships = [
            "attributed_to",
            "authored_by",
            "uses",
            "targets",
            "indicates",
            "delivers",
            "communicates_with",
            "exploits",
        ]

        for rel_type in expected_relationships:
            assert rel_type in RELATIONSHIP_ROLES, f"Missing role mapping for {rel_type}"
            roles = RELATIONSHIP_ROLES[rel_type]
            assert len(roles) == 2
            assert isinstance(roles[0], str)
            assert isinstance(roles[1], str)
