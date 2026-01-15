"""Configuration management for Schema-Guided Generation."""

import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

# Load environment variables from .env file if present
load_dotenv()


class LLMProviderType(str, Enum):
    """Supported LLM providers."""

    OPENAI = "openai"
    ANTHROPIC = "anthropic"


@dataclass
class TypeDBConfig:
    """TypeDB connection configuration."""

    host: str = field(default_factory=lambda: os.getenv("TYPEDB_HOST", "localhost"))
    port: int = field(default_factory=lambda: int(os.getenv("TYPEDB_PORT", "1729")))
    database: str = field(default_factory=lambda: os.getenv("TYPEDB_DATABASE", "cti"))
    username: Optional[str] = field(default_factory=lambda: os.getenv("TYPEDB_USERNAME"))
    password: Optional[str] = field(default_factory=lambda: os.getenv("TYPEDB_PASSWORD"))
    use_tls: bool = field(
        default_factory=lambda: os.getenv("TYPEDB_USE_TLS", "false").lower() == "true"
    )

    @property
    def address(self) -> str:
        """Get the TypeDB server address."""
        return f"{self.host}:{self.port}"

    @property
    def has_credentials(self) -> bool:
        """Check if credentials are configured."""
        return self.username is not None and self.password is not None


@dataclass
class LLMConfig:
    """LLM provider configuration."""

    provider: LLMProviderType = field(
        default_factory=lambda: LLMProviderType(
            os.getenv("LLM_PROVIDER", LLMProviderType.OPENAI.value)
        )
    )
    openai_api_key: Optional[str] = field(
        default_factory=lambda: os.getenv("OPENAI_API_KEY")
    )
    anthropic_api_key: Optional[str] = field(
        default_factory=lambda: os.getenv("ANTHROPIC_API_KEY")
    )
    openai_model: str = field(
        default_factory=lambda: os.getenv("OPENAI_MODEL", "gpt-4o")
    )
    anthropic_model: str = field(
        default_factory=lambda: os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-20250514")
    )
    temperature: float = field(
        default_factory=lambda: float(os.getenv("LLM_TEMPERATURE", "0.0"))
    )
    max_retries: int = field(
        default_factory=lambda: int(os.getenv("LLM_MAX_RETRIES", "3"))
    )

    def get_api_key(self) -> str:
        """Get the API key for the configured provider."""
        if self.provider == LLMProviderType.OPENAI:
            if not self.openai_api_key:
                raise ValueError("OPENAI_API_KEY environment variable is required")
            return self.openai_api_key
        else:
            if not self.anthropic_api_key:
                raise ValueError("ANTHROPIC_API_KEY environment variable is required")
            return self.anthropic_api_key

    def get_model(self) -> str:
        """Get the model name for the configured provider."""
        if self.provider == LLMProviderType.OPENAI:
            return self.openai_model
        return self.anthropic_model


@dataclass
class PipelineConfig:
    """Pipeline execution configuration."""

    max_correction_attempts: int = field(
        default_factory=lambda: int(os.getenv("MAX_CORRECTION_ATTEMPTS", "3"))
    )
    verbose: bool = field(
        default_factory=lambda: os.getenv("VERBOSE", "false").lower() == "true"
    )
    dry_run: bool = field(
        default_factory=lambda: os.getenv("DRY_RUN", "false").lower() == "true"
    )


@dataclass
class Config:
    """Main application configuration."""

    typedb: TypeDBConfig = field(default_factory=TypeDBConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    pipeline: PipelineConfig = field(default_factory=PipelineConfig)

    # Project paths
    project_root: Path = field(
        default_factory=lambda: Path(__file__).parent.parent.resolve()
    )

    @property
    def schema_path(self) -> Path:
        """Path to the TypeQL schema file."""
        return self.project_root / "schema" / "cti_schema.tql"

    @property
    def schema_docs_path(self) -> Path:
        """Path to the schema documentation for LLM."""
        return self.project_root / "schema" / "schema_docs.md"

    @property
    def samples_path(self) -> Path:
        """Path to sample CTI reports."""
        return self.project_root / "samples" / "reports"


# Global configuration instance
_config: Optional[Config] = None


def get_config() -> Config:
    """Get the global configuration instance."""
    global _config
    if _config is None:
        _config = Config()
    return _config


def reset_config() -> None:
    """Reset the global configuration (useful for testing)."""
    global _config
    _config = None
