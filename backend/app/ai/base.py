"""The contract every LLM provider implements."""

from abc import ABC, abstractmethod

from app.ai.schemas import AlertFacts, ChatTurn, QueryPlan, QueryResult, Task


class LLMError(Exception):
    """A provider could not answer. ``message`` is safe to show to the user."""

    def __init__(self, message: str, code: str = "llm_unavailable") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class LLMProvider(ABC):
    name: str
    model: str
    is_mock: bool = False

    @abstractmethod
    def plan_query(self, question: str, history: list[ChatTurn]) -> QueryPlan:
        """Turn a question into a validated filter. Never returns SQL."""

    @abstractmethod
    def answer(self, question: str, history: list[ChatTurn], result: QueryResult) -> str:
        """Answer a question from the rows that were found, in Markdown."""

    @abstractmethod
    def analyze(self, task: Task, alert: AlertFacts, notes: list[str]) -> str:
        """Analyze one alert, in Markdown."""
