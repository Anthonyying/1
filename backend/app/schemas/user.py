import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, AliasPath, BaseModel, Field, SecretStr, StringConstraints

from app.core.enums import AuditOutcome, RoleName
from app.schemas.common import OrmModel, StrictModel

USERNAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{2,63}")
MIN_PASSWORD_LENGTH = 12


def normalize_username(value: str) -> str:
    value = value.strip().lower()
    if not USERNAME_PATTERN.fullmatch(value):
        raise ValueError("帳號須為 3 至 64 個字元，只能使用英文字母、數字、點、底線與連字號")
    return value


Username = Annotated[str, AfterValidator(normalize_username)]
DisplayName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
NewPassword = Annotated[SecretStr, Field(min_length=MIN_PASSWORD_LENGTH, max_length=128)]


class CurrentUser(OrmModel):
    """已驗證的使用者。每個請求都由資料庫重新讀取。"""

    id: uuid.UUID
    username: str
    display_name: str
    role: RoleName = Field(validation_alias=AliasPath("role", "name"))


class UserRead(CurrentUser):
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime


class UserBrief(OrmModel):
    id: uuid.UUID
    display_name: str


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - 不是密碼
    expires_in: int
    user: CurrentUser


class ChangePasswordRequest(StrictModel):
    current_password: SecretStr = Field(min_length=1, max_length=128)
    new_password: NewPassword


class UserCreate(StrictModel):
    username: Username
    display_name: DisplayName
    password: NewPassword
    role: RoleName = RoleName.USER


class UserUpdate(StrictModel):
    """只更新請求中出現的欄位。"""

    display_name: DisplayName | None = None
    role: RoleName | None = None
    is_active: bool | None = None
    password: NewPassword | None = None


class AuditActor(OrmModel):
    id: uuid.UUID
    username: str


class AuditLogRead(OrmModel):
    id: uuid.UUID
    actor: AuditActor | None
    action: str
    target_type: str | None
    target_id: str | None
    outcome: AuditOutcome
    ip_address: str | None
    request_id: str | None
    details: dict[str, Any]
    created_at: datetime
