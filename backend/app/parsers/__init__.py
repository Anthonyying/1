"""日誌解析、清洗與分類。匯入各模組即完成註冊。"""

from . import structured, syslog, web  # noqa: F401
from .base import parse, register

__all__ = ["parse", "register"]
