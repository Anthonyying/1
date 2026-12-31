"""每條規則的門檻邊界，以及跨批次的行為。"""

from datetime import timedelta

import pytest

from app.detection import DetectionConfig, detect, entity_risk, severity_for

from .helpers import IP, NOW, START, login, request

CONFIG = DetectionConfig()
HOUR = 3600


def run(logs, since=START):
    return detect(logs, since=since, config=CONFIG, model=None)


def only(logs, rule_id, **options):
    return [d for d in run(logs, **options) if d.rule_id == rule_id]


# --- AUTH-001 ---


def test_brute_force_threshold_and_score():
    assert run([login(i) for i in range(4)]) == []
    logs = [login(i) for i in range(5)]
    (found,) = run(logs)
    assert (found.rule_id, found.event_type) == ("AUTH-001", "brute_force")
    assert (found.risk_score, found.severity, found.event_count) == (60, "medium", 5)
    assert (found.source_ip, found.username) == (IP, "root")
    assert found.log_ids == [log.id for log in logs]
    assert found.dedup_key == f"AUTH-001:{IP}:2026-03-16T09"
    assert only([login(i) for i in range(100)], "AUTH-001")[0].risk_score == 85


def test_slow_failures_are_ignored():
    assert run([login(i * 120) for i in range(10)]) == []


def test_success_after_failures():
    (found,) = run([*(login(i) for i in range(6)), login(10, ok=True)])
    assert (found.risk_score, found.severity, found.event_count) == (95, "critical", 7)


@pytest.mark.parametrize(
    "success",
    [login(2000, ok=True), login(10, ok=True, ip="10.0.0.1"), login(1, ok=True)],
    ids=["too_late", "other_source", "before_threshold"],
)
def test_unrelated_success_is_not_linked(success):
    (found,) = run([*(login(i) for i in range(6)), success])
    assert found.risk_score < 90


def test_success_in_a_later_batch_still_escalates():
    failures = [login(i) for i in range(6)]
    success = login(120, ok=True)
    (first,) = run(failures)
    (second,) = run([*failures, success], since=success.occurred_at)
    assert second.risk_score == 95
    assert first.dedup_key == second.dedup_key


def test_old_activity_is_not_reported_again():
    failures = [login(i) for i in range(6)]
    assert run([*failures, login(1200, user="x")], since=NOW + timedelta(minutes=10)) == []


def test_attack_spanning_hours_gives_one_detection_per_hour():
    found = only([login(i * 60) for i in range(150)], "AUTH-001")
    assert sorted(d.dedup_key[-2:] for d in found) == ["09", "10", "11"]


# --- AUTH-002、AUTH-004 ---


def test_password_spraying():
    assert only([login(i * 100, user=f"u{i}") for i in range(4)], "AUTH-002") == []
    assert only([login(i, user="ROOT" if i % 2 else "root") for i in range(9)], "AUTH-002") == []
    (found,) = run([login(i * 100, user=f"u{i}") for i in range(5)])
    assert (found.rule_id, found.risk_score, found.username) == ("AUTH-002", 75, None)


def test_distributed_brute_force():
    logs = [login(i * 60, ip=f"198.51.100.{i % 5}") for i in range(10)]
    assert run(logs[:9]) == []
    (found,) = run(logs)
    assert (found.rule_id, found.source_ip, found.username) == ("AUTH-004", None, "root")
    assert found.dedup_key.startswith("AUTH-004:root:")


# --- AUTH-003 ---

HISTORY = [login(-24 * HOUR * d, ok=True, user="alice", ip="10.0.0.5") for d in range(1, 11)]


@pytest.mark.parametrize(
    ("entry", "codes", "score"),
    [
        (login(0, True, "alice", "10.0.0.9"), None, None),
        (login(0, True, "alice"), ["new_network"], 45),
        (login(9 * HOUR, True, "alice", "10.0.0.5"), ["unusual_hour"], 45),
        (login(9 * HOUR, True, "ALICE"), ["new_network", "unusual_hour"], 65),
    ],
)
def test_anomalous_login(entry, codes, score):
    found = run([*HISTORY, entry], since=NOW)
    if codes is None:
        assert found == []
    else:
        assert [reason.code for reason in found[0].reasons] == codes
        assert (found[0].risk_score, found[0].username) == (score, "alice")


def test_anomalous_login_needs_ten_logins_of_history():
    assert run([*HISTORY[1:], login(0, True, "alice")], since=NOW) == []


# --- WEB-001 至 WEB-003 ---


@pytest.mark.parametrize(("count", "score"), [(299, None), (300, 55), (600, 70), (1500, 85)])
def test_request_flood(count, score):
    found = run([request(i * 50 / count) for i in range(count)])
    assert [d.risk_score for d in found] == ([] if score is None else [score])


def test_path_scanning_counts_distinct_paths():
    assert run([request(i, "/gone", 404) for i in range(50)]) == []
    assert run([request(i, f"/{i}", 404) for i in range(19)]) == []
    (found,) = run([request(i, f"/{i}", 404) for i in range(20)])
    assert (found.rule_id, found.risk_score) == ("WEB-002", 65)


def test_attack_signature_scores():
    def score(*requests):
        (found,) = run(list(requests))
        assert found.rule_id == "WEB-003"
        return found.risk_score

    assert score(request(0, "/.env", 404)) == 45
    assert score(request(0, "/.env", 200)) == 55
    assert score(request(0, "/.env", 404), request(1, "/../../etc/passwd", 404)) == 65


# --- NET-001 ---

MB = 2**20


def transfers(ip, sizes, last_hour=-1):
    return [request((last_hour - i) * HOUR, ip=ip, bytes_out=size) for i, size in enumerate(sizes)]


def test_outbound_transfer():
    history = transfers(IP, [MB * (5 + i % 3) for i in range(24)])
    assert run([*history, request(0, bytes_out=49 * MB)], since=NOW) == []
    (found,) = run([*history, request(0, bytes_out=60 * MB)], since=NOW)
    assert (found.rule_id, found.risk_score) == ("NET-001", 60)


def test_busy_source_is_compared_with_its_own_history():
    history = transfers(IP, [MB * (500 + 50 * (i % 3)) for i in range(24)])
    others = transfers("10.0.0.1", [MB] * 48)
    assert run([*history, *others, request(0, bytes_out=600 * MB)], since=NOW) == []


def test_new_source_is_compared_with_everyone():
    others = transfers("10.0.0.1", [MB * (1 + i % 2) for i in range(24)])
    assert len(run([*others, request(0, bytes_out=60 * MB)], since=NOW)) == 1
    assert run([request(0, bytes_out=60 * MB)], since=NOW) == []


# --- 共同性質 ---


def test_result_does_not_depend_on_input_order():
    logs = [login(i, user=f"u{i % 7}") for i in range(30)]
    logs += [request(i, f"/{i}", 404) for i in range(30)]
    assert run(logs) == run(logs[::-1])


def test_dedup_keys_are_unique():
    logs = [login(i * 50, ok=i % 9 == 8, user=f"u{i % 7}") for i in range(300)]
    keys = [d.dedup_key for d in run(logs)]
    assert len(keys) == len(set(keys)) > 3


@pytest.mark.parametrize(
    ("score", "severity"),
    [(39, "low"), (40, "medium"), (69, "medium"), (70, "high"), (89, "high"), (90, "critical")],
)
def test_severity_boundaries(score, severity):
    assert severity_for(score) == severity


def test_entity_risk():
    assert entity_risk([], NOW) == 0
    assert entity_risk([(80, NOW)], NOW) == 80
    assert entity_risk([(80, NOW - timedelta(hours=24))], NOW) == 40
    assert entity_risk([(50, NOW), (50, NOW)], NOW) == 75
    assert entity_risk([(100, NOW - timedelta(days=8))], NOW) == 0
