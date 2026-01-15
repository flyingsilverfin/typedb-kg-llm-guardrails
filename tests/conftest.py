"""Pytest configuration and fixtures."""

import os
import pytest
from pathlib import Path


# Set test environment
os.environ.setdefault("TYPEDB_DATABASE", "cti_test")
os.environ.setdefault("LLM_PROVIDER", "openai")


@pytest.fixture
def project_root() -> Path:
    """Get the project root directory."""
    return Path(__file__).parent.parent


@pytest.fixture
def schema_path(project_root: Path) -> Path:
    """Get the path to the TypeQL schema."""
    return project_root / "schema" / "cti_schema.tql"


@pytest.fixture
def sample_reports_path(project_root: Path) -> Path:
    """Get the path to sample reports."""
    return project_root / "samples" / "reports"


@pytest.fixture
def sample_extraction() -> dict:
    """Sample extraction result for testing."""
    return {
        "entities": [
            {
                "type": "threat-actor",
                "stix_id": "threat-actor--a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "name": "APT28",
                "description": "Russian state-sponsored threat actor",
                "threat_actor_type": "nation-state",
                "sophistication": "advanced",
            },
            {
                "type": "malware",
                "stix_id": "malware--b2c3d4e5-f6a7-8901-bcde-f12345678901",
                "name": "X-Agent",
                "malware_type": "remote-access-trojan",
                "is_family": True,
            },
            {
                "type": "campaign",
                "stix_id": "campaign--c3d4e5f6-a7b8-9012-cdef-123456789012",
                "name": "Operation Fancy Bear",
                "objective": "Cyber espionage",
            },
        ],
        "relationships": [
            {
                "type": "authored-by",
                "source_ref": "threat-actor--a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "target_ref": "malware--b2c3d4e5-f6a7-8901-bcde-f12345678901",
            },
            {
                "type": "attributed-to",
                "source_ref": "campaign--c3d4e5f6-a7b8-9012-cdef-123456789012",
                "target_ref": "threat-actor--a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            },
        ],
    }


@pytest.fixture
def invalid_extraction() -> dict:
    """Extraction with schema violation for testing correction."""
    return {
        "entities": [
            {
                "type": "person",  # Invalid type - should be threat-actor
                "stix_id": "person--invalid-123",
                "name": "John Smith",
            },
            {
                "type": "malware",
                "stix_id": "malware--valid-456",
                "name": "TestMalware",
            },
        ],
        "relationships": [
            {
                "type": "authored-by",
                "source_ref": "person--invalid-123",  # Invalid - person can't author
                "target_ref": "malware--valid-456",
            },
        ],
    }
