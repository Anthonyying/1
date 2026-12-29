import uuid
from datetime import datetime
from enum import StrEnum
from typing import Literal
from zoneinfo import ZoneInfo

from pydantic import AliasPath, AwareDatetime, BaseModel, Field

from app.core.enums import ReportType
from app.schemas.common import OrmModel, StrictModel
from app.schemas.user import UserBrief


class ValueType(StrEnum):
    """儲存格的意義。快照保存原始值，由網頁、PDF 與 CSV 各自轉為文字。"""

    TEXT = "text"
    NUMBER = "number"
    BYTES = "bytes"
    PERCENT = "percent"
    TIME = "time"
    SEVERITY = "severity"
    EVENT_TYPE = "event_type"
    DETECTOR = "detector"
    ALERT_STATUS = "alert_status"


class ReportMetric(BaseModel):
    label: str
    value: float | int
    type: ValueType = ValueType.NUMBER


class ReportColumn(BaseModel):
    key: str
    label: str
    type: ValueType = ValueType.TEXT


class ReportSection(BaseModel):
    title: str
    note: str | None = None
    # 有圖表時，第一欄為時間，其餘各欄為數列
    chart: Literal["line", "stacked"] | None = None
    columns: list[ReportColumn]
    rows: list[dict[str, str | int | float | None]]


class ReportContent(BaseModel):
    """報告快照。網頁、PDF 與 CSV 都由它產生，因此數字必定一致。"""

    timezone: str
    summary: str
    warnings: list[str] = []
    metrics: list[ReportMetric]
    sections: list[ReportSection]


class ReportCreate(StrictModel):
    type: ReportType
    start: AwareDatetime = Field(alias="from", description="包含")
    end: AwareDatetime = Field(alias="to", description="不包含；晚於目前時間時以目前時間為準")
    timezone: ZoneInfo | None = Field(
        default=None, description="顯示時間所用的 IANA 時區，預設為 APP_TIMEZONE"
    )


class ReportRead(OrmModel):
    id: uuid.UUID
    type: ReportType = Field(validation_alias="report_type")
    title: str
    period_start: datetime
    period_end: datetime
    created_by: UserBrief | None = Field(
        validation_alias="creator", description="null 代表系統自動產生"
    )
    created_at: datetime


class ReportDetail(ReportRead):
    timezone: str = Field(validation_alias=AliasPath("data", "timezone"))
    summary: str = Field(validation_alias=AliasPath("data", "summary"))
    warnings: list[str] = Field(validation_alias=AliasPath("data", "warnings"))
    metrics: list[ReportMetric] = Field(validation_alias=AliasPath("data", "metrics"))
    sections: list[ReportSection] = Field(validation_alias=AliasPath("data", "sections"))


class ReportDocument(BaseModel):
    """轉換 PDF 或 CSV 所需的全部內容。"""

    title: str
    period_start: datetime
    period_end: datetime
    created_by: str
    created_at: datetime
    content: ReportContent
