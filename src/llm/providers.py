"""LLM provider abstraction for OpenAI and Anthropic."""

from abc import ABC, abstractmethod
from typing import Any, Optional

from langchain_anthropic import ChatAnthropic
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI

from src.config import LLMConfig, LLMProviderType, get_config


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    def __init__(self, config: Optional[LLMConfig] = None):
        """Initialize the provider.

        Args:
            config: LLM configuration. Uses global config if not provided.
        """
        self.config = config or get_config().llm
        self._model: Optional[BaseChatModel] = None

    @property
    @abstractmethod
    def model(self) -> BaseChatModel:
        """Get the LangChain chat model."""
        pass

    def invoke(
        self,
        messages: list[BaseMessage],
        **kwargs: Any,
    ) -> BaseMessage:
        """Invoke the LLM with messages.

        Args:
            messages: List of messages to send.
            **kwargs: Additional arguments for the model.

        Returns:
            The model's response message.
        """
        return self.model.invoke(messages, **kwargs)

    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        output_schema: Optional[type] = None,
        **kwargs: Any,
    ) -> Any:
        """Generate structured output from the LLM.

        Args:
            system_prompt: System prompt for the LLM.
            user_prompt: User prompt with the task.
            output_schema: Optional Pydantic model for structured output.
            **kwargs: Additional arguments for the model.

        Returns:
            The model's response, parsed if schema provided.
        """
        messages = [
            SystemMessage(content=system_prompt),
            HumanMessage(content=user_prompt),
        ]

        if output_schema is not None:
            # Use structured output mode
            structured_model = self.model.with_structured_output(output_schema)
            return structured_model.invoke(messages, **kwargs)

        return self.invoke(messages, **kwargs)


class OpenAIProvider(LLMProvider):
    """OpenAI LLM provider using GPT-4."""

    @property
    def model(self) -> BaseChatModel:
        """Get the OpenAI chat model."""
        if self._model is None:
            self._model = ChatOpenAI(
                model=self.config.openai_model,
                api_key=self.config.openai_api_key,
                temperature=self.config.temperature,
                max_retries=self.config.max_retries,
            )
        return self._model


class AnthropicProvider(LLMProvider):
    """Anthropic LLM provider using Claude."""

    @property
    def model(self) -> BaseChatModel:
        """Get the Anthropic chat model."""
        if self._model is None:
            self._model = ChatAnthropic(
                model=self.config.anthropic_model,
                api_key=self.config.anthropic_api_key,
                temperature=self.config.temperature,
                max_retries=self.config.max_retries,
            )
        return self._model


def get_llm_provider(
    provider_type: Optional[LLMProviderType] = None,
    config: Optional[LLMConfig] = None,
) -> LLMProvider:
    """Factory function to get an LLM provider.

    Args:
        provider_type: Type of provider. Uses config default if not provided.
        config: LLM configuration. Uses global config if not provided.

    Returns:
        An LLM provider instance.

    Raises:
        ValueError: If an unknown provider type is specified.
    """
    config = config or get_config().llm
    provider_type = provider_type or config.provider

    if provider_type == LLMProviderType.OPENAI:
        return OpenAIProvider(config)
    elif provider_type == LLMProviderType.ANTHROPIC:
        return AnthropicProvider(config)
    else:
        raise ValueError(f"Unknown LLM provider type: {provider_type}")
