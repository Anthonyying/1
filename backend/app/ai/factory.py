"""Chooses the provider from configuration. Add a provider by registering a builder here."""

import logging
from collections.abc import Callable
from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.ai.base import LLMProvider
from app.ai.mock import MockProvider

logger = logging.getLogger(__name__)


class LLMSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LLM_", extra="ignore")

    provider: str = "mock"
    api_key: SecretStr = SecretStr("")
    model: str = ""
    base_url: str = ""


def _anthropic(settings: LLMSettings) -> LLMProvider:
    from app.ai.anthropic_provider import DEFAULT_MODEL, AnthropicProvider

    return AnthropicProvider(
        api_key=settings.api_key.get_secret_value(),
        model=settings.model or DEFAULT_MODEL,
        base_url=settings.base_url or None,
    )


def _openai_compatible(settings: LLMSettings) -> LLMProvider:
    from app.ai.openai_compatible import OpenAICompatibleProvider

    if not settings.base_url or not settings.model:
        raise ValueError("LLM_PROVIDER=openai_compatible needs LLM_BASE_URL and LLM_MODEL")
    return OpenAICompatibleProvider(
        base_url=settings.base_url,
        model=settings.model,
        api_key=settings.api_key.get_secret_value(),
    )


PROVIDERS: dict[str, Callable[[LLMSettings], LLMProvider]] = {
    "anthropic": _anthropic,
    "openai_compatible": _openai_compatible,
}


def build_provider(settings: LLMSettings) -> LLMProvider:
    name = settings.provider.strip().lower() or "mock"
    if name == "mock":
        return MockProvider()
    if name not in PROVIDERS:
        raise ValueError(
            f"Unknown LLM_PROVIDER {name!r}. Use mock or one of: {', '.join(PROVIDERS)}"
        )
    # A self-hosted server may need no key, so only the hosted service falls back to mock mode here.
    if name == "anthropic" and not settings.api_key.get_secret_value().strip():
        logger.warning("LLM_PROVIDER is anthropic but LLM_API_KEY is empty: using mock mode")
        return MockProvider()
    return PROVIDERS[name](settings)


@lru_cache
def get_provider() -> LLMProvider:
    return build_provider(LLMSettings())
