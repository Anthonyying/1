"""網站與流量規則 WEB-001 至 WEB-003、NET-001。"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime
from statistics import median
from urllib.parse import unquote_plus

from ..config import DetectionConfig
from ..types import Detection, NormalizedLog, Reason
from .base import build, group_by, hour_of, preview, source_ip, threshold_hits, unique


def _is_web(log: NormalizedLog) -> bool:
    return log.http_path is not None


def request_flood(
    logs: Sequence[NormalizedLog], since: datetime, config: DetectionConfig
) -> list[Detection]:
    """WEB-001：同一來源短時間大量請求。"""
    results = []
    seconds = int(config.flood_window.total_seconds())
    for ip, requests in group_by(filter(_is_web, logs), source_ip).items():
        for hit in threshold_hits(requests, config.flood_window, config.flood_requests, since):
            ratio = hit.peak / config.flood_requests
            results.append(
                build(
                    rule_id="WEB-001",
                    event_type="request_flood",
                    title=f"{ip} 短時間大量請求",
                    score=85 if ratio >= 5 else 70 if ratio >= 2 else 55,
                    confidence=0.8,
                    logs=hit.logs,
                    trigger=hit.trigger,
                    ip=ip,
                    mitre="T1499",
                    reasons=[
                        Reason(
                            "request_rate",
                            f"{ip} 在 {seconds} 秒內最多送出 {hit.peak} 次請求。",
                            hit.peak,
                            config.flood_requests,
                        )
                    ],
                )
            )
    return results


def path_scanning(
    logs: Sequence[NormalizedLog], since: datetime, config: DetectionConfig
) -> list[Detection]:
    """WEB-002：同一來源有許多不同路徑回傳 4xx。"""
    results = []
    failed = (log for log in logs if _is_web(log) and 400 <= (log.http_status or 0) < 500)
    for ip, requests in group_by(failed, source_ip).items():
        hits = threshold_hits(
            requests, config.scan_window, config.scan_paths, since, lambda log: log.http_path
        )
        for hit in hits:
            paths = unique(log.http_path for log in hit.logs)
            results.append(
                build(
                    rule_id="WEB-002",
                    event_type="suspicious_ip",
                    title=f"{ip} 掃描網站路徑",
                    score=65,
                    confidence=0.8,
                    logs=hit.logs,
                    trigger=hit.trigger,
                    ip=ip,
                    mitre="T1595",
                    reasons=[
                        Reason(
                            "failed_paths",
                            f"{ip} 有 {len(paths)} 個路徑回傳 4xx，例如 {preview(paths, 3)}。",
                            hit.peak,
                            config.scan_paths,
                        )
                    ],
                )
            )
    return results


# 假設：只涵蓋常見的公開攻擊手法，不能取代 WAF。
# 內容由攻擊者控制，因此不使用無上限的重複，避免超長請求拖慢比對（ReDoS）。
_SIGNATURES: dict[str, re.Pattern[str]] = {
    "SQL 注入": re.compile(
        r"['\"\d)] ?\bunion (?:all )?select\b"
        r"|\bunion (?:all )?select\b.{0,200}(?:,|\bfrom\b)"
        r"|['\"] ?(?:or|and) ['\"\d]|\b(?:sleep|benchmark) ?\( ?\d|; ?drop table\b",
        re.I,
    ),
    "路徑穿越": re.compile(r"(?:\.\.[/\\]){2}|/etc/(?:passwd|shadow)\b", re.I),
    "跨站腳本": re.compile(r"< ?script\b|\bjavascript:|<[^<>]{1,200}\bon(?:error|load) ?=", re.I),
    "命令注入": re.compile(
        r"(?:;|\||&&|`|\$\() ?(?:cat|id|whoami|wget|curl|bash|sh|nc)\b|\$\{jndi:", re.I
    ),
    "敏感檔案": re.compile(r"/\.(?:env|git/|aws/|ssh/|htpasswd)|/wp-config\.php", re.I),
}
_SQL_COMMENT = re.compile(r"/\*.{0,200}?\*/")
_SPACES = re.compile(r"\s+")
_SCANNER = re.compile(r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|nuclei|zgrab", re.I)


def find_attacks(log: NormalizedLog) -> list[str]:
    """回傳命中的攻擊類型。解碼兩次以涵蓋雙重 URL 編碼。"""
    if log.http_path is None:
        return []
    target = f"{log.http_path}?{log.attributes.get('query', '')}"
    once = unquote_plus(target)
    # 註解與連續空白常用來規避比對，先統一成一個空格。
    candidates = {
        _SPACES.sub(" ", _SQL_COMMENT.sub(" ", text)) for text in (target, once, unquote_plus(once))
    }
    found = [
        name
        for name, pattern in _SIGNATURES.items()
        if any(pattern.search(text) for text in candidates)
    ]
    if log.user_agent and _SCANNER.search(log.user_agent):
        found.append("掃描工具")
    return found


def attack_signature(
    logs: Sequence[NormalizedLog], since: datetime, config: DetectionConfig
) -> list[Detection]:
    """WEB-003：請求內容符合已知攻擊特徵，單一請求即觸發。"""
    results = []
    attacks = {log.id: kinds for log in logs if (kinds := find_attacks(log))}
    matched = (log for log in logs if log.id in attacks)
    for ip, requests in group_by(matched, source_ip).items():
        hours: dict[datetime, list[NormalizedLog]] = defaultdict(list)
        for log in requests:
            hours[hour_of(log.occurred_at)].append(log)
        for group in hours.values():
            if group[-1].occurred_at < since:
                continue
            types = unique(kind for log in group for kind in attacks[log.id])
            served = sum(200 <= (log.http_status or 0) < 300 for log in group)
            repeated = len(group) >= 3 or len(types) >= 2
            reasons = [
                Reason(
                    "attack_signature",
                    f"{ip} 送出 {len(group)} 次攻擊請求，類型為 {preview(types)}。",
                    len(group),
                    1,
                )
            ]
            if served:
                text = f"其中 {served} 次回傳 2xx，需確認攻擊是否成功。"
                reasons.append(Reason("attack_success_status", text, served, None))
            results.append(
                build(
                    rule_id="WEB-003",
                    event_type="suspicious_ip",
                    title=f"{ip} 對網站送出攻擊請求",
                    score=(65 if repeated else 45) + (10 if served else 0),
                    confidence=0.8 if repeated else 0.6,
                    logs=group,
                    trigger=group[0].occurred_at,
                    ip=ip,
                    mitre="T1190",
                    reasons=reasons,
                )
            )
    return results


def outbound_transfer(
    logs: Sequence[NormalizedLog], since: datetime, config: DetectionConfig
) -> list[Detection]:
    """NET-001：某一小時送往同一來源的資料量遠高於平時。

    優先與該來源先前各小時比較；歷史不足時改與所有來源先前各小時比較，
    讓第一次出現的來源也能判斷。兩者都不足時不判斷。
    """
    hourly: dict[tuple[datetime, str], list[NormalizedLog]] = defaultdict(list)
    for log in logs:
        if log.source_ip and log.bytes_out:
            hourly[hour_of(log.occurred_at), log.source_ip].append(log)
    totals = {key: sum(log.bytes_out or 0 for log in group) for key, group in hourly.items()}
    results = []
    for (hour, ip), group in hourly.items():
        total = totals[hour, ip]
        if group[-1].occurred_at < since or total < config.transfer_min_bytes:
            continue
        earlier = [(key[1], value) for key, value in totals.items() if key[0] < hour]
        history = [value for other, value in earlier if other == ip]
        if len(history) < config.transfer_min_history:
            history = [value for _, value in earlier]
        if len(history) < config.transfer_min_history:
            continue
        center = median(history)
        spread = median(abs(value - center) for value in history)
        limit = center + config.transfer_mad_multiplier * spread
        if total <= limit:
            continue
        results.append(
            build(
                rule_id="NET-001",
                event_type="traffic_anomaly",
                title=f"{ip} 流出流量異常",
                score=60,
                confidence=0.65,
                logs=group,
                trigger=group[0].occurred_at,
                ip=ip,
                mitre="T1048",
                reasons=[
                    Reason(
                        "outbound_bytes",
                        f"一小時內送往 {ip} 共 {total / 2**20:.0f} MB，"
                        f"平時中位數為 {center / 2**20:.1f} MB。",
                        total,
                        round(max(limit, config.transfer_min_bytes)),
                    )
                ],
            )
        )
    return results
