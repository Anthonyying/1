"""登入相關規則 AUTH-001 至 AUTH-004。"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta

from ..config import DetectionConfig
from ..types import Detection, NormalizedLog, Reason
from .base import account, build, group_by, hour_of, preview, source_ip, threshold_hits, unique


def brute_force(
    logs: Sequence[NormalizedLog], since: datetime, config: DetectionConfig
) -> list[Detection]:
    """AUTH-001：單一來源大量登入失敗；隨後登入成功時改以成功登入作為觸發點。"""
    successes = group_by((log for log in logs if log.is_successful_login), source_ip)
    results = []
    for ip, failures in group_by((x for x in logs if x.is_failed_login), source_ip).items():
        # 成功登入可能與先前的失敗分屬不同批次，因此先取得回看期間內的全部活動。
        earliest = failures[0].occurred_at
        hits = threshold_hits(
            failures, config.brute_force_window, config.brute_force_failures, earliest
        )
        compromised: dict[datetime, Detection] = {}
        for hit in hits:
            last = hit.logs[-1].occurred_at
            logins = [
                log
                for log in successes.get(ip, ())
                if hit.trigger <= log.occurred_at <= last + config.success_after_failures
            ]
            count = len(hit.logs)
            reason = Reason(
                "failed_logins",
                f"{ip} 登入失敗 {count} 次，{_minutes(config.brute_force_window)}內最多 "
                f"{hit.peak} 次。",
                hit.peak,
                config.brute_force_failures,
            )
            for hour_logins in _by_hour(logins):
                if hour_logins[-1].occurred_at < since:
                    continue
                users = unique(account(log) for log in hour_logins)
                names = preview(users) or "未知帳號"
                compromised[hour_of(hour_logins[0].occurred_at)] = build(
                    rule_id="AUTH-001",
                    event_type="brute_force",
                    title=f"{ip} 多次失敗後成功登入 {names}",
                    score=95,
                    confidence=0.9,
                    logs=sorted([*hit.logs, *hour_logins], key=lambda log: log.occurred_at),
                    trigger=hour_logins[0].occurred_at,
                    ip=ip,
                    user=users[0] if len(users) == 1 else None,
                    mitre="T1110",
                    reasons=[
                        reason,
                        Reason(
                            "success_after_failures",
                            f"隨後成功登入 {names}，帳號可能已遭入侵。",
                            len(hour_logins),
                            1,
                        ),
                    ],
                )
            if last >= since and hour_of(hit.trigger) not in compromised:
                users = unique(account(log) for log in hit.logs)
                results.append(
                    build(
                        rule_id="AUTH-001",
                        event_type="brute_force",
                        title=f"{ip} 暴力破解登入",
                        score=min(85, 60 + count - config.brute_force_failures),
                        confidence=0.85,
                        logs=hit.logs,
                        trigger=hit.trigger,
                        ip=ip,
                        user=users[0] if len(users) == 1 else None,
                        mitre="T1110",
                        reasons=[reason],
                    )
                )
        results.extend(compromised.values())
    return results


def _minutes(window: timedelta) -> str:
    return f" {int(window.total_seconds() // 60)} 分鐘"


def _by_hour(logs: Sequence[NormalizedLog]) -> list[list[NormalizedLog]]:
    hours: dict[datetime, list[NormalizedLog]] = defaultdict(list)
    for log in logs:
        hours[hour_of(log.occurred_at)].append(log)
    return list(hours.values())


def password_spraying(
    logs: Sequence[NormalizedLog], since: datetime, config: DetectionConfig
) -> list[Detection]:
    """AUTH-002：同一來源對許多帳號登入失敗。"""
    results = []
    for ip, failures in group_by((x for x in logs if x.is_failed_login), source_ip).items():
        hits = threshold_hits(
            failures, config.spraying_window, config.spraying_accounts, since, account
        )
        for hit in hits:
            users = unique(account(log) for log in hit.logs)
            results.append(
                build(
                    rule_id="AUTH-002",
                    event_type="brute_force",
                    title=f"{ip} 對 {len(users)} 個帳號嘗試登入",
                    score=75,
                    confidence=0.85,
                    logs=hit.logs,
                    trigger=hit.trigger,
                    ip=ip,
                    mitre="T1110.003",
                    reasons=[
                        Reason(
                            "distinct_accounts",
                            f"{ip} 登入失敗的帳號包括 {preview(users)}。",
                            len(users),
                            config.spraying_accounts,
                        )
                    ],
                )
            )
    return results


def distributed_brute_force(
    logs: Sequence[NormalizedLog], since: datetime, config: DetectionConfig
) -> list[Detection]:
    """AUTH-004：多個來源嘗試同一帳號，每個 IP 都低於 AUTH-001 門檻時仍能發現。"""
    results = []
    failures = (log for log in logs if log.is_failed_login and log.source_ip)
    for user, attempts in group_by(failures, account).items():
        hits = threshold_hits(
            attempts, config.distributed_window, config.distributed_sources, since, source_ip
        )
        for hit in hits:
            sources = unique(log.source_ip for log in hit.logs)
            if len(hit.logs) < config.distributed_failures:
                continue
            results.append(
                build(
                    rule_id="AUTH-004",
                    event_type="brute_force",
                    title=f"{len(sources)} 個來源嘗試登入帳號 {user}",
                    score=75,
                    confidence=0.75,
                    logs=hit.logs,
                    trigger=hit.trigger,
                    user=user,
                    mitre="T1110",
                    reasons=[
                        Reason(
                            "failed_logins",
                            f"帳號 {user} 登入失敗 {len(hit.logs)} 次。",
                            len(hit.logs),
                            config.distributed_failures,
                        ),
                        Reason(
                            "distinct_sources",
                            f"來源包括 {preview(sources)}。",
                            len(sources),
                            config.distributed_sources,
                        ),
                    ],
                )
            )
    return results


def _network(ip: str) -> str:
    prefix = 64 if ":" in ip else 24
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def anomalous_login(
    logs: Sequence[NormalizedLog], since: datetime, config: DetectionConfig
) -> list[Detection]:
    """AUTH-003：帳號從未見過的網段，或在不尋常的時段登入成功。

    時段以 config.timezone 的當地時間計算。沒有 GeoIP 資料，因此不判斷「不可能的移動」。
    """
    results = []
    successes = (log for log in logs if log.is_successful_login)
    for user, logins in group_by(successes, account).items():
        networks: set[str] = set()
        hours: set[int] = set()
        flagged: dict[datetime, list[tuple[NormalizedLog, list[Reason]]]] = defaultdict(list)
        for count, login in enumerate(logins):
            network = _network(login.source_ip) if login.source_ip else None
            hour = login.occurred_at.astimezone(config.timezone).hour
            if count >= config.login_history and login.occurred_at >= since:
                reasons = _login_reasons(user, network, hour, networks, hours, config)
                if reasons:
                    flagged[hour_of(login.occurred_at)].append((login, reasons))
            if network:
                networks.add(network)
            hours.add(hour)
        for group in flagged.values():
            _, reasons = max(group, key=lambda item: len(item[1]))
            both = len(reasons) == 2
            sources = unique(login.source_ip for login, _ in group)
            results.append(
                build(
                    rule_id="AUTH-003",
                    event_type="anomalous_login",
                    title=f"帳號 {user} 異常登入",
                    score=65 if both else 45,
                    confidence=0.7 if both else 0.5,
                    logs=[login for login, _ in group],
                    trigger=group[0][0].occurred_at,
                    entity=user,
                    ip=sources[0] if len(sources) == 1 else None,
                    user=user,
                    mitre="T1078",
                    reasons=reasons,
                )
            )
    return results


def _login_reasons(
    user: str,
    network: str | None,
    hour: int,
    networks: set[str],
    hours: set[int],
    config: DetectionConfig,
) -> list[Reason]:
    reasons = []
    if network and networks and network not in networks:
        known = preview(sorted(networks))
        text = f"帳號 {user} 從未見過的網段 {network} 登入，過往網段為 {known}。"
        reasons.append(Reason("new_network", text, network, None))
    distance = min(min(abs(hour - h), 24 - abs(hour - h)) for h in hours)
    if distance > config.login_hour_tolerance:
        text = f"登入時間為當地 {hour:02d} 時，與過往時段相差 {distance} 小時。"
        reasons.append(Reason("unusual_hour", text, distance, config.login_hour_tolerance))
    return reasons
