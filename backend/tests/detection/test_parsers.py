"""日誌解析、清洗與分類。"""

import json
import time
from datetime import UTC, datetime, timedelta, timezone

import pytest

from app.detection.rules.traffic import find_attacks
from app.parsers import parse

NOW = datetime(2026, 3, 10, tzinfo=UTC)


def run(source_type, text, tz=UTC, now=NOW):
    content = text if isinstance(text, bytes) else text.encode()
    return parse(content, source_type, tz=tz, now=now)


def one(source_type, text, **options):
    result = run(source_type, text, **options)
    assert result.errors == []
    assert len(result.logs) == 1
    return result.logs[0]


def ssh(message):
    return one("ssh", f"Mar  5 08:01:02 web-01 sshd[812]: {message}")


# --- 編碼與清洗 ---


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_encodings(encoding):
    log = one("ssh", "Mar  5 08:00:00 主機 sshd[1]: 測試".encode(encoding))
    assert (log.hostname, log.message) == ("主機", "測試")


def test_invalid_bytes_control_characters_and_nul_are_removed():
    log = one("linux_syslog", b"Mar  5 08:00:00 h app: \x1b[31mred\x1b[0m\x00\x07 \xff\r\n")
    assert log.message == "red \ufffd"
    assert "\x00" not in log.raw


def test_json_escapes_cannot_smuggle_unstorable_characters():
    text = r'{"time":"2026-03-05T08:00:00Z","message":"a\u0000b","x":{"k\u0000":["\ud800z"]}}'
    log = one("generic", text)
    assert log.message == "ab"
    assert log.attributes == {"x": {"k": ["z"]}}
    json.dumps(log.attributes, ensure_ascii=False).encode()


# --- syslog 時間 ---


@pytest.mark.parametrize(
    ("stamp", "now", "expected"),
    [
        ("Dec 31 23:59:00", datetime(2027, 1, 1, 0, 30, tzinfo=UTC), "2026-12-31"),
        ("Jan  1 00:10:00", datetime(2026, 12, 31, 23, 50, tzinfo=UTC), "2027-01-01"),
        ("Feb 29 10:00:00", datetime(2026, 3, 1, tzinfo=UTC), "2024-02-29"),
    ],
)
def test_syslog_year_inference(stamp, now, expected):
    log = one("ssh", f"{stamp} h sshd[1]: x", now=now)
    assert log.occurred_at.date().isoformat() == expected


def test_timezone_applies_only_when_missing():
    tz = timezone(timedelta(hours=8))
    assert one("ssh", "Mar  5 08:00:00 h sshd[1]: x", tz=tz).occurred_at.hour == 0
    assert one("ssh", "2026-03-05T08:00:00.5Z h sshd[1]: x", tz=tz).occurred_at.hour == 8


# --- SSH 與 Linux ---


def test_ssh_failed_password():
    log = ssh("Failed password for invalid user admin from 203.0.113.5 port 51234 ssh2")
    assert log.is_failed_login
    assert (log.category, log.source_type, log.process) == ("auth", "ssh", "sshd")
    assert (log.source_ip, log.username) == ("203.0.113.5", "admin")


def test_ssh_accepted_publickey_with_fingerprint():
    log = ssh("Accepted publickey for bob from 2001:DB8::2 port 22 ssh2: ED25519 SHA256:abc")
    assert log.is_successful_login
    assert (log.username, log.source_ip) == ("bob", "2001:db8::2")


def test_ssh_username_cannot_forge_source_ip():
    log = ssh(
        "Failed password for invalid user x from 10.0.0.1 port 1 ssh2 from "
        "203.0.113.9 port 4000 ssh2"
    )
    assert log.source_ip == "203.0.113.9"


def test_ssh_invalid_user_line_is_not_a_second_failed_login():
    assert not ssh("Invalid user admin from 203.0.113.5 port 51234").is_failed_login


def test_repeated_message_is_expanded_with_unique_ids():
    text = (
        "Mar  5 08:01:02 h sshd[1]: message repeated 4 times: "
        "[ Failed password for root from 203.0.113.5 port 22 ssh2]"
    )
    logs = run("ssh", text).logs
    assert [log.is_failed_login for log in logs] == [True] * 4
    assert len({log.id for log in logs}) == 4


def test_bad_lines_are_reported_with_line_numbers():
    result = run("ssh", "Mar  5 08:00:00 h cron[1]: job\n\nnot a log\nFeb 31 08:00:00 h sshd: x")
    assert [log.process for log in result.logs] == ["cron"]
    assert [error.line_number for error in result.errors] == [3, 4]


@pytest.mark.parametrize(
    ("line", "category", "action"),
    [
        ("sudo:   alice : TTY=pts/0 ; COMMAND=/bin/ls", "auth", "privilege"),
        ("useradd[9]: new user: name=eve", "auth", "account_change"),
        ("kernel: eth0 up", "system", "message"),
        ("sshd-session[1]: Failed password for a from 10.0.0.1 port 2 ssh2", "auth", "login"),
        ("sshd[1]: Connection closed by 10.0.0.1 port 2 [preauth]", "network", "connection"),
    ],
)
def test_linux_classification(line, category, action):
    log = one("linux_syslog", f"Mar  5 08:00:00 host {line}")
    assert (log.category, log.action) == (category, action)


# --- 網站 ---


def web(request, status=200, tail='"-" "curl/8"'):
    return one("web", f'192.0.2.5 - - [05/Mar/2026:16:00:00 +0800] "{request}" {status} 12 {tail}')


def test_web_combined_line():
    log = web("GET /items?id=1 HTTP/1.1")
    assert log.occurred_at.hour == 8
    assert (log.http_method, log.http_path, log.http_status) == ("GET", "/items", 200)
    assert (log.bytes_out, log.user_agent, log.attributes) == (12, "curl/8", {"query": "id=1"})


def test_web_common_format_and_malformed_request():
    assert web("GET / HTTP/1.0", tail="").user_agent is None
    assert web(r"\x16\x03\x01", 400).http_method is None


def test_web_login_outcomes():
    assert web("POST /login HTTP/1.1", 401).is_failed_login
    assert not web("POST /login HTTP/1.1", 302).is_successful_login
    assert not web("GET /login HTTP/1.1", 401).is_failed_login


@pytest.mark.parametrize(
    ("target", "attack"),
    [
        ("/p?id=1%27%20OR%20%271%27=%271", "SQL 注入"),
        ("/p?id=1+UNION+ALL+SELECT+1,2", "SQL 注入"),
        ("/p?id=1%27/**/union/**/select/**/password/**/from/**/users", "SQL 注入"),
        ("/f?n=..%252f..%252f..%252fetc/passwd", "路徑穿越"),
        ("/s?q=%3Cscript%3Ealert(1)", "跨站腳本"),
        ("/s?q=;cat%20/tmp/x", "命令注入"),
        ("/.env", "敏感檔案"),
    ],
)
def test_attack_signatures(target, attack):
    assert attack in find_attacks(web(f"GET {target} HTTP/1.1"))


@pytest.mark.parametrize(
    "target",
    [
        "/search?q=student+union+select+committee",
        "/blog/how-to-drop-a-table",
        "/search?q=rock+%26+roll",
        "/people/o'brien",
        "/environment",
        "/docs/../index.html",
    ],
)
def test_ordinary_requests_are_not_attacks(target):
    assert find_attacks(web(f"GET {target} HTTP/1.1")) == []


@pytest.mark.parametrize(
    "payload",
    [
        "<" * 16_000,
        "' " + "%20" * 5_000,
        "'" + "/**/" * 4_000,
        "1 union/**/" * 1_400,
        "../" * 5_000,
    ],
    ids=["tags", "spaces", "comments", "union", "traversal"],
)
def test_hostile_requests_do_not_slow_matching(payload):
    started = time.perf_counter()
    find_attacks(web(f"GET /{payload} HTTP/1.1"))
    assert time.perf_counter() - started < 0.5


# --- CSV、JSON、Windows ---


def test_csv_aliases_quotes_and_bad_rows():
    result = run(
        "generic",
        "Timestamp,src_ip,user,event_type,note\n"
        '2026-03-05T08:00:00Z,203.0.113.5,root,login_failed,"a, b"\n'
        "2026-03-05T08:00:00Z,not-an-ip,root,login,x\n"
        "too,few\n"
        "yesterday,192.0.2.1,root,login,x\n",
    )
    first, second = result.logs
    assert first.is_failed_login
    assert (first.source_type, first.attributes) == ("generic", {"note": "a, b"})
    assert (second.source_ip, second.outcome) == (None, "unknown")
    assert "not-an-ip" in second.raw
    assert [error.line_number for error in result.errors] == [4, 5]


def test_csv_action_with_separate_outcome():
    text = "time,user,action,outcome\n2026-03-05T08:00:00Z,a,login,success"
    assert one("generic", text).is_successful_login


def test_json_array_and_ndjson_agree():
    rows = [
        {"time": 1772697600, "ip": "192.0.2.1", "path": "/.env", "status": "404"},
        {"time": "2026-03-05T08:00:01Z", "ip": "192.0.2.1", "path": "/", "status": 200},
    ]
    array = run("generic", json.dumps(rows, indent=2)).logs
    lines = run("generic", "\n".join(map(json.dumps, rows))).logs
    assert [(x.occurred_at, x.http_path, x.http_status) for x in array] == [
        (x.occurred_at, x.http_path, x.http_status) for x in lines
    ]
    assert array[0].http_status == 404


def test_values_outside_column_range_become_none():
    text = '{"time":1772697600,"path":"/","status":99999,"bytes":1e400,"dest_port":70000}'
    log = one("generic", text.replace("1e400", "99999999999999999999"))
    assert (log.http_status, log.bytes_out, log.dest_port) == (None, None, None)


@pytest.mark.parametrize(
    ("text", "errors"),
    [
        ('{"time":1}\n{oops}', 2),
        ("[1, 2]", 2),
        ("[{", 1),
        ('{"message":"x"}', 1),
        ('{"time":1772697600,"x":NaN}', 1),
        ("", 0),
    ],
)
def test_bad_json_is_reported_not_raised(text, errors):
    result = run("generic", text)
    assert (len(result.logs), len(result.errors)) == (0, errors)


def windows(event_id, **data):
    record = {
        "EventID": event_id,
        "TimeCreated": "/Date(1772697600000)/",
        "Computer": "dc-01",
        "EventData": {"TargetUserName": "alice", "IpAddress": "::ffff:192.0.2.7", **data},
    }
    return one("windows", json.dumps(record))


def test_windows_failed_logon():
    log = windows(4625, LogonType=3)
    assert log.is_failed_login
    assert (log.source_ip, log.username, log.event_code) == ("192.0.2.7", "alice", "4625")
    assert log.occurred_at == datetime(2026, 3, 5, 8, tzinfo=UTC)


def test_windows_service_logon_is_not_a_user_login():
    assert windows(4624, LogonType=10).is_successful_login
    assert not windows(4624, LogonType=5).is_successful_login


def test_windows_csv_export():
    text = "EventID,TimeCreated,TargetUserName\n4625,2026-03-05T08:00:00Z,bob"
    assert one("windows", text).is_failed_login


def test_unknown_source_type_is_rejected():
    with pytest.raises(ValueError, match="不支援"):
        run("xml", "x")
