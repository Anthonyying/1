from typing import Annotated, Any

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, IPvAnyAddress


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: Any = None
    request_id: str | None = None


class ErrorResponse(BaseModel):
    error: ErrorDetail


class Page[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int


class OrmModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class StrictModel(BaseModel):
    """請求內容：拒絕未知欄位，避免拼錯的欄位被默默忽略。"""

    model_config = ConfigDict(extra="forbid")


# 驗證 IP 格式並轉為標準字串
IpString = Annotated[IPvAnyAddress, AfterValidator(str)]


class PageParams(BaseModel):
    page: int
    page_size: int


class TimeRange(BaseModel):
    """包含 start，不包含 end。"""

    start: AwareDatetime | None = None
    end: AwareDatetime | None = None
