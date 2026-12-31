"""ML-001：以 Isolation Forest 判斷單一 IP 的行為是否偏離平時。

一個時間視窗必須同時符合兩個條件才算異常：
1. 模型的異常分數高於基準資料的 model_quantile 分位數。
2. 至少一項特徵偏離基準中位數 model_min_deviation 倍以上。
只靠第一個條件時，正常流量中最特別的 2% 也會被回報。第二個條件排除這種誤報，
並提供可以解釋的理由。
"""

from __future__ import annotations

import hashlib
import io
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest

from .config import DetectionConfig
from .rules.base import account, build, unique
from .types import Detection, NormalizedLog, Reason

type Array = NDArray[np.float64]

FEATURES: dict[str, str] = {
    "requests": "活動次數",
    "login_failure_ratio": "登入失敗率",
    "accounts": "不同帳號數",
    "paths": "不同路徑數",
    "client_error_ratio": "4xx 比例",
    "bytes_out": "流出資料量",
    "off_hours": "非上班時間",
}
_NAMES = list(FEATURES)
_RATIOS = [_NAMES.index("login_failure_ratio"), _NAMES.index("client_error_ratio")]
_OFF_HOURS = _NAMES.index("off_hours")
# 離散程度的下限，避免基準資料幾乎不變時放大微小差異。數量類特徵已取對數。
_MIN_SCALE = np.array([0.25, 0.08, 0.25, 0.25, 0.08, 0.5, 1.0])


@dataclass(frozen=True, slots=True)
class BaselineModel:
    forest: IsolationForest
    threshold: float
    center: Array
    scale: Array
    version: str


@dataclass(frozen=True, slots=True)
class Window:
    ip: str
    start: datetime
    logs: list[NormalizedLog]
    features: Array


def windows(logs: Sequence[NormalizedLog], config: DetectionConfig) -> list[Window]:
    """依 IP 與固定時間切割。活動太少的視窗比例不穩定，不列入。"""
    size = config.model_window.total_seconds()
    groups: dict[tuple[str, float], list[NormalizedLog]] = defaultdict(list)
    for log in logs:
        if log.source_ip:
            groups[log.source_ip, log.occurred_at.timestamp() // size].append(log)
    return [
        Window(ip, datetime.fromtimestamp(index * size, UTC), group, _features(group, config))
        for (ip, index), group in sorted(groups.items())
        if len(group) >= config.model_min_logs
    ]


def _features(logs: Sequence[NormalizedLog], config: DetectionConfig) -> Array:
    logins = [log for log in logs if log.action == "login"]
    requests = [log for log in logs if log.http_path is not None]
    errors = sum(400 <= (log.http_status or 0) < 500 for log in requests)
    start, end = config.work_hours
    return np.array(
        [
            np.log1p(len(logs)),
            sum(log.is_failed_login for log in logins) / max(1, len(logins)),
            np.log1p(len(unique(account(log) for log in logs))),
            np.log1p(len(unique(log.http_path for log in logs))),
            errors / max(1, len(requests)),
            np.log1p(sum(log.bytes_out or 0 for log in logs)),
            float(not start <= logs[0].occurred_at.astimezone(config.timezone).hour < end),
        ]
    )


def train(
    logs: Sequence[NormalizedLog], config: DetectionConfig, *, trained_at: datetime
) -> BaselineModel | None:
    """以平時日誌訓練。視窗少於 model_min_windows 時回傳 None，系統只執行規則。"""
    data = np.array([window.features for window in windows(logs, config)])
    if len(data) < config.model_min_windows:
        return None
    forest = IsolationForest(n_estimators=200, random_state=config.random_seed).fit(data)
    center = np.median(data, axis=0)
    deviation = 1.4826 * np.median(np.abs(data - center), axis=0)
    return BaselineModel(
        forest=forest,
        threshold=float(np.quantile(-forest.score_samples(data), config.model_quantile)),
        center=center,
        scale=np.maximum(deviation, _MIN_SCALE),
        version=f"iforest-{trained_at.astimezone(UTC):%Y%m%dT%H%M%SZ}",
    )


def save(model: BaselineModel, path: Path) -> str:
    """寫入模型檔並回傳 SHA-256，呼叫端必須另外保存，供載入時比對。"""
    buffer = io.BytesIO()
    joblib.dump(model, buffer)
    content = buffer.getvalue()
    temporary = path.with_suffix(".tmp")
    temporary.write_bytes(content)
    temporary.replace(path)
    return hashlib.sha256(content).hexdigest()


def load(path: Path, sha256: str) -> BaselineModel:
    """joblib 檔能執行任意程式碼，因此先比對雜湊值才反序列化。"""
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != sha256:
        raise ValueError("模型檔的 SHA-256 不符，拒絕載入")
    model = joblib.load(io.BytesIO(content))
    if not isinstance(model, BaselineModel):
        raise ValueError("模型檔的內容不是 BaselineModel")
    return model


def _deviations(data: Array, sizes: Array, model: BaselineModel) -> Array:
    scale = np.tile(model.scale, (len(data), 1))
    # 樣本少時比例本來就會大幅波動，以二項分布的標準誤作為下限。
    for column in _RATIOS:
        rate = np.clip(model.center[column], 0.05, 0.95)
        scale[:, column] = np.maximum(scale[:, column], np.sqrt(rate * (1 - rate) / sizes))
    result: Array = (data - model.center) / scale
    # 只有兩種值，偏離倍數沒有意義；仍供模型參考，但不能單獨觸發。
    result[:, _OFF_HOURS] = 0
    return result


def behavior_anomaly(
    logs: Sequence[NormalizedLog],
    since: datetime,
    config: DetectionConfig,
    model: BaselineModel,
) -> list[tuple[Detection, float]]:
    """回傳 (偵測結果, 0–1 的模型分數)。同一 IP 同一小時的異常視窗合併為一筆。"""
    candidates = [w for w in windows(logs, config) if w.logs[-1].occurred_at >= since]
    if not candidates:
        return []
    data = np.array([window.features for window in candidates])
    sizes = np.array([len(window.logs) for window in candidates], dtype=float)
    anomaly = -model.forest.score_samples(data)
    deviations = _deviations(data, sizes, model)
    strongest = np.abs(deviations).max(axis=1)
    flagged = (anomaly >= model.threshold) & (strongest >= config.model_min_deviation)
    hours: dict[tuple[str, datetime], list[int]] = defaultdict(list)
    for index in np.flatnonzero(flagged):
        window = candidates[index]
        hours[window.ip, window.start.replace(minute=0)].append(int(index))
    results = []
    for (ip, _), indexes in hours.items():
        peak = max(indexes, key=lambda i: float(strongest[i]))
        # 模型分數在門檻處為 0，偏離越大越接近 1。
        score = 1 - config.model_min_deviation / float(strongest[peak])
        members = [log for i in indexes for log in candidates[i].logs]
        detection = build(
            rule_id="ML-001",
            event_type="behavior_anomaly",
            detector="ml",
            title=f"{ip} 行為異常",
            score=40 + 29 * score,  # 只有模型命中時上限為 69
            confidence=0.4 + 0.3 * score,
            logs=members,
            trigger=candidates[indexes[0]].start,
            ip=ip,
            mitre=None,
            model_version=model.version,
            reasons=_reasons(deviations[peak], config),
        )
        results.append((detection, score))
    return results


def _reasons(deviations: Array, config: DetectionConfig) -> list[Reason]:
    reasons = []
    for index in np.argsort(-np.abs(deviations), kind="stable"):
        value = float(deviations[index])
        if abs(value) < config.model_min_deviation:
            break
        name = _NAMES[index]
        direction = "高於" if value > 0 else "低於"
        text = f"{FEATURES[name]}明顯{direction}平時，偏離 {abs(value):.1f} 倍。"
        reasons.append(Reason(f"model_{name}", text, round(value, 1), config.model_min_deviation))
    return reasons
