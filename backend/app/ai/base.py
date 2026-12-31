"""The contract every LLM provider implements."""

from abc import ABC, abstractmethod
from typing import TypeVar

from pydantic import BaseModel

from app.ai import prompts
from app.ai.schemas import Analysis, EventFacts, LogFacts, QueryAnswer, QueryPlan, QueryResult, Turn

ResponseT = TypeVar("ResponseT", bound=BaseModel)
TIMEOUT_SECONDS = 30.0
MAX_RETRIES = 1


class LLMError(Exception):
    """A provider could not answer. ``message`` is safe to show to the user."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class LLMProvider(ABC):
    """What the application asks of a provider."""

    name: str
    model: str
    is_mock: bool = False

    @abstractmethod
    def plan_query(self, question: str, history: list[Turn]) -> QueryPlan:
        """Turn a question into a validated filter. Never returns SQL."""

    @abstractmethod
    def answer(self, question: str, history: list[Turn], result: QueryResult) -> str:
        """Answer a question from the rows that were found, in Markdown."""

    @abstractmethod
    def analyze(self, event: EventFacts) -> Analysis:
        """Analyze one event."""

    @abstractmethod
    def analyze_logs(self, logs: list[LogFacts]) -> Analysis:
        """Analyze log entries an operator picked, oldest first."""


class StructuredLLMProvider(LLMProvider):
    """Base for real models: a subclass only has to implement ``complete``."""

    @abstractmethod
    def complete(self, *, system: str, user: str, response_model: type[ResponseT]) -> ResponseT:
        """Return the model's reply validated as ``response_model``, or raise ``LLMError``."""

    def plan_query(self, question: str, history: list[Turn]) -> QueryPlan:
        return self.complete(
            system=prompts.PLANNER,
            user=prompts.plan_prompt(question, history),
            response_model=QueryPlan,
        )

    def answer(self, question: str, history: list[Turn], result: QueryResult) -> str:
        user = prompts.answer_prompt(question, history, result)
        return self.complete(system=prompts.ANALYST, user=user, response_model=QueryAnswer).answer

    def analyze(self, event: EventFacts) -> Analysis:
        return self.complete(
            system=prompts.ANALYST, user=prompts.analysis_prompt(event), response_model=Analysis
        )

    def analyze_logs(self, logs: list[LogFacts]) -> Analysis:
        return self.complete(
            system=prompts.ANALYST, user=prompts.logs_prompt(logs), response_model=Analysis
        )
