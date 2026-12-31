"""偵測門檻。

預設值都是假設，只用合成日誌驗證過，上線前應以實際環境的日誌校準。
修改時請同步更新 docs/modules.md 的規則表。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta, tzinfo
from zoneinfo import ZoneInfo


@dataclass(frozen=True, slots=True)
class DetectionConfig:
    # 上班時間與登入時段採用的當地時區
    timezone: tzinfo = ZoneInfo("Asia/Taipei")
    work_hours: tuple[int, int] = (8, 19)
    # AUTH-001 暴力破解
    brute_force_failures: int = 5
    brute_force_window: timedelta = timedelta(minutes=5)
    success_after_failures: timedelta = timedelta(minutes=10)
    # AUTH-002 密碼噴灑
    spraying_accounts: int = 5
    spraying_window: timedelta = timedelta(minutes=10)
    # AUTH-003 異常登入
    login_history: int = 10
    login_hour_tolerance: int = 2
    # AUTH-004 分散式暴力破解
    distributed_failures: int = 10
    distributed_sources: int = 5
    distributed_window: timedelta = timedelta(minutes=30)
    # WEB-001 大量請求
    flood_requests: int = 300
    flood_window: timedelta = timedelta(seconds=60)
    # WEB-002 路徑掃描
    scan_paths: int = 20
    scan_window: timedelta = timedelta(minutes=5)
    # NET-001 流出流量
    transfer_min_bytes: int = 50 * 1024 * 1024
    transfer_mad_multiplier: float = 6.0
    transfer_min_history: int = 12
    # ML-001 行為異常
    model_window: timedelta = timedelta(minutes=5)
    model_min_windows: int = 200
    model_min_logs: int = 10
    model_quantile: float = 0.98
    model_min_deviation: float = 6.0
    random_seed: int = 42
