"""Tests for the CTI extractor."""

import pytest
from pathlib import Path

from src.llm.extractor import (
    CTIExtraction,
    ExtractedEntity,
    ExtractedRelationship,
)


class TestExtractedEntity:
    """Tests for ExtractedEntity model."""

    def test_entity_creation(self):
        """Test creating an extracted entity."""
        entity = ExtractedEntity(
            type="threat-actor",
            stix_id="threat-actor--123",
            name="APT28",
            description="Russian threat actor",
            threat_actor_type="nation-state",
        )

        assert entity.type == "threat-actor"
        assert entity.name == "APT28"
        assert entity.threat_actor_type == "nation-state"

    def test_entity_optional_fields(self):
        """Test entity with minimal fields."""
        entity = ExtractedEntity(
            type="malware",
            stix_id="malware--456",
            name="TestMalware",
        )

        assert entity.type == "malware"
        assert entity.name == "TestMalware"
        assert entity.description is None
        assert entity.malware_type is None


class TestExtractedRelationship:
    """Tests for ExtractedRelationship model."""

    def test_relationship_creation(self):
        """Test creating an extracted relationship."""
        rel = ExtractedRelationship(
            type="attributed-to",
            source_ref="campaign--123",
            target_ref="threat-actor--456",
        )

        assert rel.type == "attributed-to"
        assert rel.source_ref == "campaign--123"
        assert rel.target_ref == "threat-actor--456"


class TestCTIExtraction:
    """Tests for CTIExtraction model."""

    def test_extraction_creation(self):
        """Test creating a complete extraction."""
        extraction = CTIExtraction(
            entities=[
                ExtractedEntity(
                    type="threat-actor",
                    stix_id="threat-actor--123",
                    name="APT28",
                ),
                ExtractedEntity(
                    type="malware",
                    stix_id="malware--456",
                    name="X-Agent",
                ),
            ],
            relationships=[
                ExtractedRelationship(
                    type="authored-by",
                    source_ref="threat-actor--123",
                    target_ref="malware--456",
                ),
            ],
        )

        assert len(extraction.entities) == 2
        assert len(extraction.relationships) == 1

    def test_extraction_model_dump(self):
        """Test converting extraction to dict."""
        extraction = CTIExtraction(
            entities=[
                ExtractedEntity(
                    type="threat-actor",
                    stix_id="threat-actor--123",
                    name="APT28",
                    description=None,  # Should be excluded
                ),
            ],
            relationships=[],
        )

        result = extraction.model_dump(exclude_none=True)

        assert "entities" in result
        assert len(result["entities"]) == 1
        assert "description" not in result["entities"][0]

    def test_empty_extraction(self):
        """Test creating an empty extraction."""
        extraction = CTIExtraction()

        assert extraction.entities == []
        assert extraction.relationships == []


class TestExtractionFromSampleReport:
    """Tests for extraction logic using sample text."""

    def test_extract_threat_actor_mentions(self):
        """Test that we can identify threat actor patterns in text."""
        sample_text = """
        The threat actor APT28, also known as Fancy Bear, has been conducting
        cyber espionage operations since 2004.
        """

        # Test pattern matching that would be used in extraction
        import re
        apt_pattern = r"APT[\-]?\d+"
        matches = re.findall(apt_pattern, sample_text)

        assert "APT28" in matches

    def test_extract_malware_mentions(self):
        """Test that we can identify malware patterns in text."""
        sample_text = """
        The attackers deployed the X-Agent RAT along with the CHOPSTICK backdoor.
        """

        # Common malware name patterns (with optional space before type suffix)
        import re
        malware_pattern = r"[A-Z][a-zA-Z\-]+\s*(?:RAT|backdoor|trojan|malware)"
        matches = re.findall(malware_pattern, sample_text)

        # Should find at least one malware mention
        assert len(matches) >= 1

    def test_extract_ioc_patterns(self):
        """Test extraction of IOC patterns."""
        sample_text = """
        Indicators:
        - IP: 192.168.1.100
        - Domain: malicious.example.com
        - SHA256: a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456
        """

        import re

        # IP pattern
        ip_pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        ips = re.findall(ip_pattern, sample_text)
        assert "192.168.1.100" in ips

        # Domain pattern (simplified)
        domain_pattern = r"[a-zA-Z0-9\-]+\.[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}"
        domains = re.findall(domain_pattern, sample_text)
        assert "malicious.example.com" in domains

        # SHA256 pattern
        sha256_pattern = r"[a-fA-F0-9]{64}"
        hashes = re.findall(sha256_pattern, sample_text)
        assert len(hashes) == 1
