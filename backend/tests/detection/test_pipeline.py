"""整合測試：合成日誌的原始文字 → 解析 → 偵測。"""

import random
import time
from datetime import UTC, datetime, timedelta

import pytest

from app.detection import DetectionConfig, detect, load, save, train
from app.detection.synthetic import ATTACKER, SyntheticLogs, web_line
from app.parsers import parse

CONFIG = DetectionConfig()
NOW = datetime(2026, 4, 1, tzinfo=UTC)
START = datetime(2026, 1, 1, tzinfo=UTC)


def read(source_type, lines):
    result = parse("\n".join(lines).encode(), source_type, tz=UTC, now=NOW)
    assert result.errors == []
    return result.logs


def run(source_type, lines, model=None, since=START):
    return detect(read(source_type, lines), since=since, config=CONFIG, model=model)


@pytest.fixture(scope="module")
def model():
    logs = read("web", SyntheticLogs(seed=1000).normal_web(minutes=240))
    trained = train(logs, CONFIG, trained_at=NOW)
    assert trained is not None
    return trained


# --- 正常流量不應產生任何結果 ---


@pytest.mark.parametrize("seed", range(20))
def test_normal_logs_give_no_detections(seed, model):
    assert run("ssh", SyntheticLogs(seed).normal_ssh(days=30)) == []
    assert run("web", SyntheticLogs(seed).normal_web(), model) == []


# --- 攻擊情境 ---


@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        (lambda s, at: s.brute_force(at), {"AUTH-001": 75}),
        (lambda s, at: s.brute_force(at, succeeds=True), {"AUTH-001": 95}),
        (lambda s, at: s.password_spraying(at), {"AUTH-001": 67, "AUTH-002": 75}),
        (lambda s, at: s.distributed_brute_force(at), {"AUTH-004": 75}),
        (lambda s, at: s.login(at, "alice", ATTACKER), {"AUTH-003": 65}),
    ],
    ids=["brute_force", "compromised", "spraying", "distributed", "anomalous_login"],
)
def test_ssh_scenarios(scenario, expected):
    logs = SyntheticLogs()
    lines = logs.normal_ssh() + scenario(logs, logs.start + timedelta(days=13, hours=14))
    random.Random(0).shuffle(lines)  # noqa: S311 - 輸入順序不應影響結果
    assert {d.rule_id: d.risk_score for d in run("ssh", lines)} == expected


@pytest.mark.parametrize("seed", range(10))
@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("request_flood", "WEB-001"),
        ("web_scan", "WEB-002"),
        ("web_attacks", "WEB-003"),
        ("bulk_download", "NET-001"),
        ("object_enumeration", "ML-001"),
    ],
)
def test_web_scenarios(seed, scenario, expected, model):
    logs = SyntheticLogs(seed)
    attack = getattr(logs, scenario)(logs.start + timedelta(minutes=90))
    found = run("web", logs.normal_web() + attack, model)
    assert expected in {d.rule_id for d in found}
    assert {d.source_ip for d in found} == {ATTACKER}


# --- 模型 ---


def test_enumeration_needs_the_model_and_stays_medium(model):
    logs = SyntheticLogs()
    lines = logs.normal_web() + logs.object_enumeration(logs.start + timedelta(minutes=90))
    assert run("web", lines) == []
    for found in run("web", lines, model):
        assert (found.detector, found.model_version) == ("ml", model.version)
        assert 40 <= found.risk_score <= 69
        assert found.reasons[0].code == "model_client_error_ratio"


def test_rule_and_model_merge_into_hybrid(model):
    logs = SyntheticLogs()
    lines = logs.web_scan(logs.start)
    (rule,) = run("web", lines)
    (hybrid,) = run("web", lines, model)
    assert (rule.detector, hybrid.detector) == ("rule", "hybrid")
    assert rule.risk_score < hybrid.risk_score <= rule.risk_score + 15
    assert hybrid.dedup_key == rule.dedup_key


def test_training_needs_enough_windows():
    logs = read("web", SyntheticLogs().normal_web(minutes=10))
    assert train(logs, CONFIG, trained_at=NOW) is None


def test_model_file_round_trip_and_tampering(tmp_path, model):
    path = tmp_path / "model.joblib"
    digest = save(model, path)
    logs = SyntheticLogs()
    lines = logs.web_scan(logs.start)
    parsed = read("web", lines)
    results = [
        detect(parsed, since=START, config=CONFIG, model=m) for m in (model, load(path, digest))
    ]
    assert results[0] == results[1]
    path.write_bytes(path.read_bytes() + b"x")
    with pytest.raises(ValueError, match="SHA-256"):
        load(path, digest)


# --- 效能：docs/requirements.md 的單次匯入上限 ---


def test_fifty_thousand_lines(model):
    logs = SyntheticLogs()
    lines = [
        web_line(logs.start + timedelta(seconds=i / 20), f"192.0.2.{i % 200}")
        for i in range(50_000)
    ]
    started = time.perf_counter()
    run("web", lines, model)
    assert time.perf_counter() - started < 30  # 60 秒的上限另需留給資料庫寫入
