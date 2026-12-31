"""解析器的註冊表與共用工具。

新增格式：寫一個產生器函式，逐筆產出 NormalizedLog 或 ParseError，再以 @register 註冊。
壞掉的資料只會成為 ParseError，不會中斷整批匯入。
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, tzinfo

from app.detection.types import NormalizedLog, ParseError, ParseResult

from .cleaning import MAX_LINE_LENGTH, clean_line, decode


@dataclass(frozen=True, slots=True)
class ParseContext:
    source_type: str
    tz: tzinfo
    """日誌沒有時區資訊時採用的時區。"""
    now: datetime
    """推算 syslog 年份的基準時間。"""


type Record = NormalizedLog | ParseError
type Parser = Callable[[str, ParseContext], Iterator[Record]]

_PARSERS: dict[str, Parser] = {}


def register(*source_types: str) -> Callable[[Parser], Parser]:
    def decorate(parser: Parser) -> Parser:
        for source_type in source_types:
            _PARSERS[source_type] = parser
        return parser

    return decorate


def by_line(parse_line: Callable[[str, ParseContext], list[NormalizedLog]]) -> Parser:
    """把單行解析函式轉成解析器。函式以 ValueError 表示無法解析。"""

    def parser(text: str, context: ParseContext) -> Iterator[Record]:
        for number, raw in enumerate(text.split("\n"), 1):
            if len(raw) > MAX_LINE_LENGTH:
                yield ParseError(number, "單行超過 64 KB")
                continue
            line = clean_line(raw)
            if not line:
                continue
            try:
                yield from parse_line(line, context)
            except (ValueError, OverflowError) as error:
                yield ParseError(number, str(error))

    return parser


def parse(content: bytes, source_type: str, *, tz: tzinfo, now: datetime) -> ParseResult:
    parser = _PARSERS.get(source_type)
    if parser is None:
        raise ValueError(f"不支援的日誌來源 {source_type!r}，可用：{', '.join(sorted(_PARSERS))}")
    result = ParseResult([], [])
    for record in parser(decode(content), ParseContext(source_type, tz, now)):
        if isinstance(record, ParseError):
            result.errors.append(record)
        else:
            result.logs.append(record)
    return result
