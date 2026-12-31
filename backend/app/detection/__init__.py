"""威脅偵測引擎。介面定義見 docs/modules.md。"""

from .config import DetectionConfig
from .engine import detect
from .model import BaselineModel, load, save, train
from .scoring import entity_risk
from .types import Detection, NormalizedLog, ParseError, ParseResult, Reason, severity_for

__all__ = [
    "BaselineModel",
    "Detection",
    "DetectionConfig",
    "NormalizedLog",
    "ParseError",
    "ParseResult",
    "Reason",
    "detect",
    "entity_risk",
    "load",
    "save",
    "severity_for",
    "train",
]
