"""Provider for self-hosted or third-party servers that speak the OpenAI chat completions format."""

import json
import logging

import httpx
from pydantic import ValidationError

from app.ai.base import MAX_RETRIES, TIMEOUT_SECONDS, LLMError, ResponseT, StructuredLLMProvider

logger = logging.getLogger(__name__)


class OpenAICompatibleProvider(StructuredLLMProvider):
    name = "openai_compatible"

    def __init__(
        self, base_url: str, model: str, api_key: str = "", client: httpx.Client | None = None
    ) -> None:
        self.model = model
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._client = client or httpx.Client(
            timeout=TIMEOUT_SECONDS, transport=httpx.HTTPTransport(retries=MAX_RETRIES)
        )

    def complete(self, *, system: str, user: str, response_model: type[ResponseT]) -> ResponseT:
        schema = response_model.model_json_schema()
        # The schema is also in the prompt, because not every server enforces response_format.
        instructions = (
            f"{system}\n\nReply with one JSON object that matches this schema:\n"
            f"{json.dumps(schema)}"
        )
        try:
            response = self._client.post(
                self._url,
                headers=self._headers,
                json={
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": instructions},
                        {"role": "user", "content": user},
                    ],
                    "response_format": {
                        "type": "json_schema",
                        "json_schema": {"name": response_model.__name__, "schema": schema},
                    },
                },
            )
            response.raise_for_status()
            return response_model.model_validate_json(
                response.json()["choices"][0]["message"]["content"]
            )
        except httpx.HTTPStatusError as error:
            status = error.response.status_code
            logger.error("LLM request failed: status=%s", status)
            if status in (401, 403):
                raise LLMError("AI 服務拒絕了 API 金鑰，請管理員檢查 LLM_API_KEY。") from error
            if status == 429:
                raise LLMError("AI 服務目前請求過多，請稍後再試。") from error
            raise LLMError("AI 服務發生錯誤，請稍後再試。") from error
        except httpx.HTTPError as error:
            logger.warning("LLM unreachable: %s", type(error).__name__)
            raise LLMError("連不上 AI 服務，或服務沒有及時回應，請稍後再試。") from error
        except (ValidationError, ValueError, LookupError, TypeError) as error:
            logger.warning("LLM reply did not match %s", response_model.__name__)
            raise LLMError("AI 模型的回答格式不正確，請再試一次。") from error
