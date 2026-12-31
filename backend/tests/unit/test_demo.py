import ipaddress
from datetime import UTC, datetime, timedelta

import pytest

from app.parsers import parse
from app.services.demo import attack_logs, normal_logs

ALLOWED_NETWORKS = [
    ipaddress.ip_network(cidr)
    for cidr in ("203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24", "10.0.0.0/8")
]


@pytest.mark.parametrize("hour", [0, 1, 3, 5, 12, 23])
def test_demo_logs_parse_and_use_reserved_addresses_in_the_past(hour):
    now = datetime(2026, 1, 2, hour, 30, tzinfo=UTC)
    for source_type, lines in normal_logs(now) + attack_logs(now):
        result = parse("\n".join(lines).encode(), source_type, tz=UTC, now=now)
        assert result.errors == []
        assert len(result.logs) == len(lines)
        for entry in result.logs:
            assert any(ipaddress.ip_address(entry.source_ip) in net for net in ALLOWED_NETWORKS)
            assert now - timedelta(days=16) <= entry.occurred_at <= now


def test_demo_logs_are_reproducible():
    now = datetime(2026, 1, 2, tzinfo=UTC)
    assert normal_logs(now) + attack_logs(now) == normal_logs(now) + attack_logs(now)
