"""LLM routing: local Ollama (Qwen 1.5B) first, OpenRouter free models as fallback."""

from agentshield.llm.client import (
    DEFAULT_BASE_URL,
    DEFAULT_MODELS,
    LLMError,
    LLMParseError,
    OpenAICompatibleClient,
)
from agentshield.llm.router import (
    LLMProvider,
    LLMResponse,
    LLMRouter,
    LLMRouterError,
    extract_json_object,
    read_openrouter_key,
)

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_MODELS",
    "LLMError",
    "LLMParseError",
    "LLMProvider",
    "LLMResponse",
    "LLMRouter",
    "LLMRouterError",
    "OpenAICompatibleClient",
    "extract_json_object",
    "read_openrouter_key",
]
