"""由環境變數載入的設定。機密沒有預設值，缺少時程式會拒絕啟動。"""

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal, Self
from zoneinfo import ZoneInfo

from pydantic import BeforeValidator, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Compose 會把未設定的變數傳成空字串
OptionalSecret = Annotated[SecretStr | None, BeforeValidator(lambda value: value or None)]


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

    # 供機器送入日誌；沒有設定時停用
    ingest_api_key: OptionalSecret = None

    # 假設值：平台的當地時區與上班時間，用於判斷異常登入時段與非上班時間；結束時間不包含
    app_timezone: ZoneInfo = ZoneInfo("Asia/Taipei")
    work_hours_start: int = Field(default=8, ge=0, le=23)
    work_hours_end: int = Field(default=19, ge=1, le=24)

    daily_report_enabled: bool = True
    # 當地時間幾點以後產生前一天的報告，預留時間給較晚匯入的日誌
    daily_report_hour: int = Field(default=1, ge=0, le=23)

    model_dir: Path = Path("var/models")

    @model_validator(mode="after")
    def _check_work_hours(self) -> Self:
        if self.work_hours_start >= self.work_hours_end:
            raise ValueError("WORK_HOURS_START 必須早於 WORK_HOURS_END")
        return self

    @field_validator("jwt_secret")
    @classmethod
    def _check_secret_length(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value().encode()) < 32:
            raise ValueError("JWT_SECRET 至少需要 32 位元組")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()
