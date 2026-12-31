"""產生可重現的合成日誌，供測試與展示使用。

只產生文字，不會連線到任何系統。攻擊來源一律使用 RFC 5737 保留給文件的 IP 範圍，
不屬於任何真實主機。
"""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

ATTACKER = "203.0.113.50"
DEFAULT_START = datetime(2026, 3, 2, 9, 0, tzinfo=UTC)

_PAGES = (
    "/",
    "/products",
    "/products/12",
    "/about",
    "/cart",
    "/api/items",
    "/static/app.js",
    "/static/site.css",
    "/images/logo.png",
    "/contact",
)
_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"


def ssh_line(at: datetime, message: str) -> str:
    return f"{at:%b} {at.day:2d} {at:%H:%M:%S} web-01 sshd[2211]: {message}"


def web_line(
    at: datetime,
    ip: str,
    target: str = "/",
    status: int = 200,
    method: str = "GET",
    size: int = 5000,
    agent: str = _AGENT,
) -> str:
    stamp = at.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} {size} "-" "{agent}"'


class SyntheticLogs:
    def __init__(self, seed: int = 1, start: datetime = DEFAULT_START) -> None:
        self.random = random.Random(seed)  # noqa: S311 - 只用於產生測試資料
        self.start = start

    # --- SSH ---

    def normal_ssh(self, days: int = 14) -> list[str]:
        """三個帳號每天在上班時間從固定網段登入，偶爾打錯密碼。"""
        lines: list[tuple[datetime, str]] = []
        for number, user in enumerate(("alice", "bob", "carol")):
            for day in range(days):
                at = self.start + timedelta(days=day, seconds=self.random.randint(0, 3 * 3600))
                ip = f"10.0.{number}.{self.random.randint(2, 250)}"
                port = self.random.randint(30000, 60000)
                if self.random.random() < 0.2:
                    text = f"Failed password for {user} from {ip} port {port} ssh2"
                    lines.append((at - timedelta(seconds=8), text))
                lines.append((at, f"Accepted publickey for {user} from {ip} port {port} ssh2"))
        return [ssh_line(at, text) for at, text in sorted(lines)]

    def brute_force(
        self,
        at: datetime,
        ip: str = ATTACKER,
        user: str = "root",
        count: int = 20,
        succeeds: bool = False,
    ) -> list[str]:
        times = [at + timedelta(seconds=3 * i) for i in range(count + 1)]
        lines = [
            ssh_line(t, f"Failed password for {user} from {ip} port {40000 + i} ssh2")
            for i, t in enumerate(times[:-1])
        ]
        if succeeds:
            text = f"Accepted password for {user} from {ip} port 41000 ssh2"
            lines.append(ssh_line(times[-1], text))
        return lines

    def password_spraying(self, at: datetime, ip: str = ATTACKER, accounts: int = 12) -> list[str]:
        return [
            ssh_line(
                at + timedelta(seconds=10 * i),
                f"Failed password for invalid user user{i} from {ip} port {42000 + i} ssh2",
            )
            for i in range(accounts)
        ]

    def distributed_brute_force(
        self, at: datetime, user: str = "admin", ips: int = 8, per_ip: int = 2
    ) -> list[str]:
        return [
            ssh_line(
                at + timedelta(seconds=20 * i),
                f"Failed password for {user} from 198.51.100.{10 + i % ips} port {43000 + i} ssh2",
            )
            for i in range(ips * per_ip)
        ]

    def login(self, at: datetime, user: str, ip: str) -> list[str]:
        return [ssh_line(at, f"Accepted password for {user} from {ip} port 45000 ssh2")]

    # --- Web ---

    def normal_web(self, minutes: int = 120, clients: int = 12, activity: float = 0.6) -> list[str]:
        """一般瀏覽流量：少量 404 與 POST，請求數隨機變動。activity 為每分鐘上線的機率。"""
        lines: list[tuple[datetime, str]] = []
        for minute in range(minutes):
            for client in range(clients):
                if self.random.random() > activity:
                    continue
                for _ in range(self.random.randint(3, 16)):
                    at = self.start + timedelta(minutes=minute, seconds=self.random.randint(0, 59))
                    roll = self.random.random()
                    status = 404 if roll < 0.03 else 200
                    method = "POST" if roll > 0.94 else "GET"
                    page = self.random.choice(_PAGES)
                    size = max(200, int(self.random.lognormvariate(8.5, 0.6)))
                    ip = f"192.0.2.{10 + client}"
                    lines.append((at, web_line(at, ip, page, status, method, size)))
        return [line for _, line in sorted(lines)]

    def request_flood(self, at: datetime, ip: str = ATTACKER, count: int = 400) -> list[str]:
        return [web_line(at + timedelta(seconds=i // 40), ip, "/api/items") for i in range(count)]

    def web_scan(self, at: datetime, ip: str = ATTACKER, paths: int = 40) -> list[str]:
        return [
            web_line(at + timedelta(seconds=i), ip, f"/backup/{i}.zip", 404, size=150)
            for i in range(paths)
        ]

    def web_attacks(self, at: datetime, ip: str = ATTACKER) -> list[str]:
        targets = (
            "/products?id=1%27%20OR%20%271%27=%271",
            "/products?id=1+UNION+SELECT+username,password+FROM+users",
            "/download?file=..%252f..%252f..%252fetc/passwd",
            "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
        )
        return [
            web_line(at + timedelta(seconds=5 * i), ip, target, 403, size=300)
            for i, target in enumerate(targets)
        ]

    def bulk_download(self, at: datetime, ip: str = ATTACKER, minutes: int = 5) -> list[str]:
        """請求速率正常，但下載的資料量異常巨大。"""
        return [
            web_line(at + timedelta(minutes=m, seconds=6 * i), ip, "/api/items", size=80_000_000)
            for m in range(minutes)
            for i in range(8)
        ]

    def object_enumeration(self, at: datetime, ip: str = ATTACKER, minutes: int = 10) -> list[str]:
        """緩慢猜測同一個 API 的編號並全部遭拒。所有固定規則都低於門檻，只有模型會發現。"""
        return [
            web_line(at + timedelta(seconds=15 * i), ip, f"/api/items?id={i}", 403, size=150)
            for i in range(minutes * 4)
        ]
