"""規則共用的工具。"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from ..config import DetectionConfig
from ..types import Detection, NormalizedLog, Reason, severity_for


class Rule(Protocol):
    """logs 必須依時間排序，並包含 since 之前的回看資料。"""

    def __call__(
        self, logs: Sequence[NormalizedLog], since: datetime, config: DetectionConfig
    ) -> list[Detection]: ...


@dataclass(frozen=True, slots=True)
class Hit:
    """同一實體在同一個 UTC 小時內達到門檻的活動。"""

    logs: list[NormalizedLog]
    """達到門檻的視窗內全部日誌，已去除重疊。"""
    trigger: datetime
    """最早達到門檻的時間。"""
    peak: int
    """任一視窗內的最大計數。"""


def hour_of(at: datetime) -> datetime:
    return at.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def threshold_hits(
    logs: Sequence[NormalizedLog],
    window: timedelta,
    threshold: int,
    since: datetime,
    distinct: Callable[[NormalizedLog], str | None] | None = None,
) -> list[Hit]:
    """以滑動視窗計數，每個 UTC 小時最多回傳一個 Hit，與 dedup_key 的粒度一致。

    持續的攻擊在每次匯入時都會再次回報，讓次數與分數得以更新；最後一次達到門檻的
    時間早於 since 的活動則不回報。指定 distinct 時改為計算不同值的數量。
    """
    counts: Counter[str] = Counter()
    keys = [distinct(log) if distinct else str(i) for i, log in enumerate(logs)]
    start = 0
    hours: dict[datetime, list[tuple[int, int, int]]] = defaultdict(list)
    for end, log in enumerate(logs):
        if (key := keys[end]) is not None:
            counts[key] += 1
        while log.occurred_at - logs[start].occurred_at > window:
            if (old := keys[start]) is not None:
                counts[old] -= 1
                if not counts[old]:
                    del counts[old]
            start += 1
        if len(counts) >= threshold:
            hours[hour_of(log.occurred_at)].append((start, end, len(counts)))
    hits = []
    for spans in hours.values():
        if logs[spans[-1][1]].occurred_at < since:
            continue
        members: list[NormalizedLog] = []
        taken = 0
        for first, last, _ in spans:
            members.extend(logs[max(first, taken) : last + 1])
            taken = last + 1
        hits.append(Hit(members, logs[spans[0][1]].occurred_at, max(s[2] for s in spans)))
    return hits


def group_by(
    logs: Iterable[NormalizedLog], key: Callable[[NormalizedLog], str | None]
) -> dict[str, list[NormalizedLog]]:
    groups: dict[str, list[NormalizedLog]] = defaultdict(list)
    for log in logs:
        if (value := key(log)) is not None:
            groups[value].append(log)
    return dict(groups)


def source_ip(log: NormalizedLog) -> str | None:
    return log.source_ip


def account(log: NormalizedLog) -> str | None:
    """帳號不分大小寫，避免以大小寫變化規避計數。"""
    return log.username.casefold() if log.username else None


def unique(values: Iterable[str | None]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def preview(values: Sequence[str], limit: int = 5) -> str:
    text = "、".join(value[:80] for value in values[:limit])
    return f"{text} 等 {len(values)} 個" if len(values) > limit else text


def build(
    *,
    rule_id: str,
    event_type: str,
    title: str,
    score: float,
    confidence: float,
    logs: Sequence[NormalizedLog],
    trigger: datetime,
    reasons: list[Reason],
    mitre: str | None,
    ip: str | None = None,
    user: str | None = None,
    entity: str | None = None,
    detector: str = "rule",
    model_version: str | None = None,
) -> Detection:
    risk_score = min(100, max(0, round(score)))
    return Detection(
        event_type=event_type,
        detector=detector,
        rule_id=rule_id,
        title=title,
        risk_score=risk_score,
        severity=severity_for(risk_score),
        confidence=round(min(1.0, max(0.0, confidence)), 2),
        source_ip=ip,
        username=user,
        first_seen=logs[0].occurred_at,
        last_seen=logs[-1].occurred_at,
        event_count=len(logs),
        reasons=reasons,
        mitre_technique=mitre,
        dedup_key=f"{rule_id}:{entity or ip or user}:{hour_of(trigger):%Y-%m-%dT%H}",
        model_version=model_version,
        log_ids=[log.id for log in logs],
    )
