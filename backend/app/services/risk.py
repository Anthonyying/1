"""IP 與帳號的實體風險。公式見 docs/modules.md，與 app.detection.entity_risk 相同。"""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, literal, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import EntityType
from app.detection import severity_for
from app.models import Alert, EntityRiskScore, SecurityEvent
from app.schemas.common import PageParams

_COLUMNS = {EntityType.IP: SecurityEvent.source_ip, EntityType.USER: SecurityEvent.username}


def _scores(entity_type: EntityType, now: datetime) -> Select[Any]:
    """過去 7 天非誤報事件的風險，每 24 小時減半。直接由事件計算，因此標記誤報立即生效。"""
    entity = _COLUMNS[entity_type]
    hours = func.greatest(0, func.extract("epoch", literal(now) - SecurityEvent.last_seen) / 3600)
    remaining = 1 - SecurityEvent.risk_score / 100.0 * func.power(0.5, hours / 24.0)
    # 以對數相加計算連乘；下限避免 ln(0)
    product = func.exp(func.sum(func.ln(func.greatest(remaining, 1e-9))))
    return (
        select(
            literal(entity_type.value).label("entity_type"),
            (func.host(entity) if entity_type == EntityType.IP else entity).label("entity_value"),
            func.round(100 * (1 - product)).label("score"),
            func.count().label("event_count"),
            func.max(SecurityEvent.last_seen).label("last_seen"),
        )
        .outerjoin(Alert, Alert.event_id == SecurityEvent.id)
        .where(
            entity.is_not(None),
            SecurityEvent.last_seen >= now - timedelta(days=7),
            Alert.is_false_positive.is_not(True),
        )
        .group_by(entity)
    )


async def list_entities(
    db: AsyncSession, entity_type: EntityType, page: PageParams, now: datetime
) -> dict[str, Any]:
    scores = _scores(entity_type, now).subquery()
    total = await db.scalar(select(func.count()).select_from(scores))
    rows = await db.execute(
        select(scores)
        .order_by(scores.c.score.desc(), scores.c.last_seen.desc(), scores.c.entity_value)
        .limit(page.page_size)
        .offset((page.page - 1) * page.page_size)
    )
    items = [
        {**row, "score": int(row["score"]), "severity": severity_for(int(row["score"]))}
        for row in rows.mappings()
    ]
    return {"items": items, "total": total, "page": page.page, "page_size": page.page_size}


async def refresh_cache(
    db: AsyncSession, entities: dict[EntityType, set[str]], now: datetime
) -> None:
    """更新 entity_risk_scores 中受影響的實體。API 不讀取此表，因為分數會隨時間衰減。"""
    for entity_type, values in entities.items():
        if not values:
            continue
        query = _scores(entity_type, now).where(_COLUMNS[entity_type].in_(values))
        rows = [dict(row) for row in (await db.execute(query)).mappings()]
        if not rows:
            continue
        statement = insert(EntityRiskScore)
        update = {
            name: statement.excluded[name]
            for name in ("score", "event_count", "last_seen", "computed_at")
        }
        await db.execute(
            statement.on_conflict_do_update(
                index_elements=["entity_type", "entity_value"], set_=update
            ),
            [row | {"score": int(row["score"]), "computed_at": now} for row in rows],
        )
