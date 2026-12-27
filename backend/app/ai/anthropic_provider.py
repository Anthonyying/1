"""Claude provider, through the official Anthropic SDK."""

import logging
from typing import Any

import anthropic
from pydantic import ValidationError

from app.ai.base import LLMError, LLMProvider
from app.ai.prompts import ANALYST, PLANNER, analysis_prompt, question_prompt
from app.ai.schemas import AlertFacts, ChatTurn, QueryPlan, QueryResult, Task

logger = logging.getLogger(__name__)

DEFAULT_MODEL = "claude-opus-5-6"
# If the safety classifiers decline a request, the API retries it on a fallback model.
_FALLBACK: dict[str, Any] = {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(
        self,
        api_key: str,
        model: str = DEFAULT_MODEL,
        base_url: str | None = None,
        client: anthropic.Anthropic | None = None,
    ) -> None:
        self.model = model
        self._client = client or anthropic.Anthropic(api_key=api_key, base_url=base_url, timeout=90.0, max_retries=1)

    def plan_query(self, question: str, history: list[ChatTurn]) -> QueryPlan:
        try:
            response = self._call(
                self._client.beta.messages.parse,
                system=PLANNER,
                messages=[*_turns(history), {"role": "user", "content": question}],
                output_config={"effort": "low"},
                output_format=QueryPlan,
            )
        except ValidationError as error:
            raise LLMError("AI 模型沒有正確理解這個問題，請換個說法再試一次。", "llm_bad_output") from error
        if response.stop_reason != "end_turn" or response.parsed_output is None:
            raise _unusable(response.stop_reason)
        return response.parsed_output

    def answer(self, question: str, history: list[ChatTurn], result: QueryResult) -> str:
        return self._write([*_turns(history), {"role": "user", "content": question_prompt(question, result)}])

    def analyze(self, task: Task, alert: AlertFacts, notes: list[str]) -> str:
        return self._write([{"role": "user", "content": analysis_prompt(task, alert, notes)}])

    def _write(self, messages: list[dict[str, Any]]) -> str:
        response = self._call(
            self._client.beta.messages.create,
            system=ANALYST,
            messages=messages,
            output_config={"effort": "medium"},
        )
        text = "\n\n".join(block.text for block in response.content if block.type == "text").strip()
        if response.stop_reason not in ("end_turn", "max_tokens") or not text:
            raise _unusable(response.stop_reason)
        if response.stop_reason == "max_tokens":
            text += "\n\n（回答因長度上限而中斷。）"
        return text

    def _call(self, method: Any, **request: Any) -> Any:
        try:
            return method(model=self.model, max_tokens=16_000, **_FALLBACK, **request)
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as error:
            logger.error("LLM credentials rejected: %s", error.status_code)
            raise LLMError("AI 服務拒絕了 API 金鑰，請管理員檢查 LLM_API_KEY。", "llm_auth") from error
        except anthropic.RateLimitError as error:
            raise LLMError("AI 服務目前請求過多，請稍後再試。", "llm_rate_limited") from error
        except anthropic.APIStatusError as error:
            logger.error("LLM request failed: status=%s type=%s", error.status_code, error.type)
            raise LLMError("AI 服務發生錯誤，請稍後再試。") from error
        except anthropic.APIConnectionError as error:
            logger.warning("LLM unreachable: %s", type(error).__name__)
            raise LLMError("連不上 AI 服務，請檢查網路或稍後再試。") from error


def _turns(history: list[ChatTurn]) -> list[dict[str, Any]]:
    """Earlier turns as plain text. A conversation has to open with a user message."""
    turns = [turn.model_dump() for turn in history]
    while turns and turns[0]["role"] != "user":
        turns.pop(0)
    return turns


def _unusable(stop_reason: str | None) -> LLMError:
    logger.warning("LLM returned no usable answer: stop_reason=%s", stop_reason)
    if stop_reason == "refusal":
        return LLMError("AI 模型拒絕回答這個問題，請換個方式描述。", "llm_refused")
    return LLMError("AI 模型沒有產生可用的回答，請再試一次。", "llm_bad_output")
