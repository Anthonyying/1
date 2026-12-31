from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.services.baseline import detection_config
from app.services.detection import _intervals

BASE = {"database_url": "postgresql+asyncpg://x", "redis_url": "redis://x", "jwt_secret": "s" * 32}


def test_working_hours_are_configurable():
    default = detection_config(Settings(**BASE))
    assert (str(default.timezone), default.work_hours) == ("Asia/Taipei", (8, 19))
    custom = Settings(**BASE, app_timezone="Europe/Paris", work_hours_start=9, work_hours_end=17)
    config = detection_config(custom)
    assert (str(config.timezone), config.work_hours) == ("Europe/Paris", (9, 17))


@pytest.mark.parametrize(
    "invalid", [{"app_timezone": "Mars/Base"}, {"work_hours_start": 19, "work_hours_end": 8}]
)
def test_invalid_working_hours_are_rejected(invalid):
    with pytest.raises(ValidationError):
        Settings(**BASE, **invalid)


def test_empty_ingest_key_disables_the_channel():
    assert Settings(**BASE, ingest_api_key="").ingest_api_key is None


def test_intervals_split_on_gaps_and_length():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    hour = timedelta(hours=1)
    assert _intervals([]) == []
    assert _intervals([start, start + 3 * hour]) == [(start, start + 4 * hour)]
    assert len(_intervals([start, start + timedelta(days=900)])) == 2
    assert [end - begin for begin, end in _intervals([start + n * hour for n in range(30)])] == [
        24 * hour,
        6 * hour,
    ]
