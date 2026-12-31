import ipaddress
from datetime import UTC, datetime, timedelta

from app.services.demo import ATTACKER_IPS, generate_logs

NOW = datetime(2026, 1, 2, tzinfo=UTC)
ALLOWED_NETWORKS = [
    ipaddress.ip_network(cidr) for cidr in ("203.0.113.0/24", "198.51.100.0/24", "10.0.0.0/8")
]


def _flatten(batches):
    return [entry for logs in batches.values() for entry in logs]


def test_demo_logs_are_synthetic_and_use_reserved_addresses():
    for entry in _flatten(generate_logs(NOW)):
        assert entry.attributes == {"synthetic": True}
        assert any(ipaddress.ip_address(entry.source_ip) in net for net in ALLOWED_NETWORKS)
        assert NOW - timedelta(hours=24) <= entry.occurred_at <= NOW


def test_demo_logs_are_reproducible():
    first, second = (
        [(e.occurred_at, e.raw) for e in _flatten(generate_logs(NOW))] for _ in range(2)
    )
    assert first == second


def test_attackers_exceed_the_brute_force_threshold():
    logs = _flatten(generate_logs(NOW))
    for ip in ATTACKER_IPS:
        times = sorted(e.occurred_at for e in logs if e.source_ip == ip and e.outcome == "failure")
        assert times[4] - times[0] < timedelta(minutes=5)
