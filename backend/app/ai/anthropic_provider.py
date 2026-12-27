"""Claude provider, through the official Anthropic SDK."""

import logging

import anthropic
from pydantic import ValidationError

from app.ai.base import MAX_RETRIES, TIMEOUT_SECONDS, LLMError, ResponseT, StructuredLLMProvider

logger = logging.getLogger(__name__)

DEFAULT_MODEL = "claude-opus-5-6"


class AnthropicProvider(StructuredLLMProvider):
    name = "anthropic"

    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_MODEL,
        base_url: str | None = None,
        client: anthropic.Anthropic | None = None,
    ) -> None:
        self.model = model
        self._client = client or anthropic.Anthropic(
            api_key=api_key, base_url=base_url, timeout=TIMEOUT_SECONDS, max_retries=MAX_RETRIES
        )

    def complete(self, *, system: str, user: str, response_model: type[ResponseT]) -> ResponseT:
        try:
            response = self._client.beta.messages.parse(
                model=self.model,
                max_tokens=16_000,
                system=system,
                messages=[{"role": "user", "content": user}],
                # The data is already gathered, so low effort answers well inside the timeout.
                output_config={"effort": "low"},
                output_format=response_model,
                # If the safety classifiers decline a request, the API retries it on a fallback model.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except ValidationError as error:
            logger.warning("LLM reply did not match %s", response_model.__name__)
            raise LLMError("AI 模型的回答格式不正確，請再試一次。") from error
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as error:
            logger.error("LLM credentials rejected: status=%s", error.status_code)
            raise LLMError("AI 服務拒絕了 API 金鑰，請管理員檢查 LLM_API_KEY。") from error
        except anthropic.RateLimitError as error:
            raise LLMError("AI 服務目前請求過多，請稍後再試。") from error
        except anthropic.APIStatusError as error:
            logger.error("LLM request failed: status=%s type=%s", error.status_code, error.type)
            raise LLMError("AI 服務發生錯誤，請稍後再試。") from error
        except anthropic.APIConnectionError as error:
            logger.warning("LLM unreachable: %s", type(error).__name__)
            raise LLMError("連不上 AI 服務，或服務沒有及時回應，請稍後再試。") from error

        if response.stop_reason == "refusal":
            logger.warning("LLM declined the request")
            raise LLMError("AI 模型拒絕回答這個問題，請換個方式描述。")
        if response.stop_reason != "end_turn" or response.parsed_output is None:
            logger.warning("LLM returned no usable answer: stop_reason=%s", response.stop_reason)
            raise LLMError("AI 模型沒有產生可用的回答，請再試一次。")
        return response.parsed_output
