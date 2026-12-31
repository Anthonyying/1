"""由環境變數載入的設定。機密沒有預設值，缺少時程式會拒絕啟動。"""

from functools import lru_cache
from typing import Literal
from zoneinfo import ZoneInfo

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    database_url: str
    redis_url: str

    jwt_secret: SecretStr
    jwt_expire_minutes: int = Field(default=60, ge=1, le=1440)

    # 同一帳號加來源 IP 的登入失敗上限
    login_max_failures: int = Field(default=5, ge=1)
    login_window_seconds: int = Field(default=900, ge=1)

    admin_username: str = "admin"
    admin_password: SecretStr | None = None

    app_timezone: ZoneInfo = ZoneInfo("Asia/Taipei")
    daily_report_enabled: bool = True
    # 當地時間幾點以後產生前一天的報告，預留時間給較晚匯入的日誌
    daily_report_hour: int = Field(default=1, ge=0, le=23)

    @field_validator("jwt_secret")
    @classmethod
    def _check_secret_length(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value().encode()) < 32:
            raise ValueError("JWT_SECRET 至少需要 32 位元組")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()
