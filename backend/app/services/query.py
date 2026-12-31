"""列表查詢共用的工具。"""

from typing import Any

from sqlalchemy import ColumnElement, Select, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from app.schemas.common import PageParams, TimeRange


async def paginate(
    db: AsyncSession, query: Select[Any], page: PageParams, *order_by: Any
) -> dict[str, Any]:
    total = await db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    rows = await db.scalars(
        query.order_by(*order_by).limit(page.page_size).offset((page.page - 1) * page.page_size)
    )
    return {
        "items": rows.unique().all(),
        "total": total,
        "page": page.page,
        "page_size": page.page_size,
    }


def equals(filters: dict[InstrumentedAttribute[Any], Any]) -> list[ColumnElement[bool]]:
    """略過值為 None 的條件。"""
    return [column == value for column, value in filters.items() if value is not None]


def within(column: InstrumentedAttribute[Any], period: TimeRange) -> list[ColumnElement[bool]]:
    conditions = []
    if period.start:
        conditions.append(column >= period.start)
    if period.end:
        conditions.append(column < period.end)
    return conditions


def contains(text: str | None, *columns: ColumnElement[str]) -> list[ColumnElement[bool]]:
    if not text:
        return []
    return [or_(*(column.icontains(text, autoescape=True) for column in columns))]
