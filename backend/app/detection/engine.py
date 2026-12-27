"""偵測入口：執行全部規則與模型，並合併兩者的結果。"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime

from .config import DetectionConfig
from .model import BaselineModel, behavior_anomaly
from .rules import RULES
from .types import Detection, NormalizedLog, severity_for


def detect(
    logs: Sequence[NormalizedLog],
    *,
    since: datetime,
    config: DetectionConfig,
    model: BaselineModel | None,
) -> list[Detection]:
    """logs 應包含 since 之前的回看資料，不需排序。model 為 None 時只執行規則。"""
    ordered = sorted(logs, key=lambda log: (log.occurred_at, log.raw))
    results = [found for rule in RULES for found in rule(ordered, since, config)]
    if model is not None:
        for anomaly, score in behavior_anomaly(ordered, since, config, model):
            _merge(results, anomaly, score)
    return sorted(results, key=lambda d: (-d.risk_score, d.first_seen, d.dedup_key))


def _merge(results: list[Detection], anomaly: Detection, score: float) -> None:
    """同一 IP、時間重疊的規則結果中，分數最高者升級為 hybrid；沒有時保留模型結果。"""
    overlapping = [
        index
        for index, found in enumerate(results)
        if found.source_ip == anomaly.source_ip
        and found.first_seen <= anomaly.last_seen
        and anomaly.first_seen <= found.last_seen
    ]
    if not overlapping:
        results.append(anomaly)
        return
    best = max(overlapping, key=lambda index: results[index].risk_score)
    rule = results[best]
    risk_score = min(100, rule.risk_score + round(15 * score))
    results[best] = replace(
        rule,
        detector="hybrid",
        risk_score=risk_score,
        severity=severity_for(risk_score),
        confidence=max(rule.confidence, anomaly.confidence),
        reasons=[*rule.reasons, *anomaly.reasons],
        model_version=anomaly.model_version,
    )
