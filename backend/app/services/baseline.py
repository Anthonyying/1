"""行為模型（ML-001）的訓練與載入。

模型檔旁的 manifest 記錄 SHA-256，載入前比對，可發現損壞或被單獨替換的模型檔；
無法防止能同時改寫兩個檔案的人，因此模型目錄只能由後端寫入。
"""

import asyncio
import json
from datetime import datetime, timedelta
from pathlib import Path

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.detection import BaselineModel, DetectionConfig, load, save, train
from app.models import Alert, EventLog, LogEntry
from app.services.log_loader import load_logs

TRAINING_PERIOD = timedelta(days=14)
TRAINING_LIMIT = 500_000
log = structlog.get_logger(__name__)


def detection_config(settings: Settings) -> DetectionConfig:
    return DetectionConfig(
        timezone=settings.app_timezone,
        work_hours=(settings.work_hours_start, settings.work_hours_end),
    )


def _write(model: BaselineModel, directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    name = f"{model.version}.joblib"
    digest = save(model, directory / name)
    manifest = directory / "current.json"
    # 最後才切換 manifest，載入端不會看到寫到一半的模型
    temporary = manifest.with_suffix(".tmp")
    temporary.write_text(json.dumps({"file": name, "sha256": digest}))
    temporary.replace(manifest)
    for old in directory.glob("iforest-*.joblib"):
        if old.name != name:
            old.unlink(missing_ok=True)


def _read(directory: Path) -> BaselineModel | None:
    manifest = directory / "current.json"
    if not manifest.exists():
        return None
    content = json.loads(manifest.read_text())
    return load(directory / Path(content["file"]).name, content["sha256"])


async def load_model(settings: Settings) -> BaselineModel | None:
    """沒有模型或模型無法驗證時回傳 None，偵測仍會執行全部規則。"""
    try:
        return await asyncio.to_thread(_read, settings.model_dir)
    except Exception:
        log.exception("baseline_model_unusable")
        return None


async def train_model(db: AsyncSession, settings: Settings, now: datetime) -> str | None:
    """以最近 14 天的日誌訓練並回傳版本；資料不足時回傳 None，並保留原有模型。

    已列為非誤報事件證據的日誌會排除，以免把攻擊學成正常行為。
    """
    suspicious = (
        select(EventLog.log_id)
        .outerjoin(Alert, Alert.event_id == EventLog.event_id)
        .where(EventLog.log_id == LogEntry.id, Alert.is_false_positive.is_not(True))
    )
    logs = await load_logs(
        db,
        LogEntry.occurred_at >= now - TRAINING_PERIOD,
        LogEntry.occurred_at <= now,
        ~suspicious.exists(),
        limit=TRAINING_LIMIT,
    )
    model = await asyncio.to_thread(train, logs, detection_config(settings), trained_at=now)
    if model is None:
        return None
    await asyncio.to_thread(_write, model, settings.model_dir)
    return model.version
