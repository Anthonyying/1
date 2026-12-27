"""Rule-based provider. It uses no language model, but every number comes from the database."""

import json
import re
from ipaddress import ip_address

from app.ai.base import LLMProvider
from app.ai.knowledge import PLAYBOOKS, playbook_for
from app.ai.schemas import (
    AlertFacts,
    ChatTurn,
    Intent,
    QueryPlan,
    QueryResult,
    Severity,
    Status,
    Task,
)

SEVERITY_LABELS: dict[Severity, str] = {"critical": "嚴重", "high": "高", "medium": "中", "low": "低"}
STATUS_LABELS: dict[Status, str] = {
    "open": "待處理",
    "investigating": "調查中",
    "resolved": "已解決",
    "closed": "已關閉",
}
_SEVERITY_PATTERNS: dict[Severity, str] = {
    "critical": r"嚴重|critical",
    "high": r"高風險|高危|高等級|\bhigh\b",
    "medium": r"中風險|中等級|\bmedium\b",
    "low": r"低風險|低等級|\blow\b",
}
_UNRESOLVED = r"未處理|沒處理|待處理|未解決|沒解決|尚未|\bopen\b|unresolved"
_STATUS_PATTERNS: dict[Status, str] = {
    "investigating": r"調查中|investigating",
    "resolved": r"(?<!未)(?<!沒)已?解決|\bresolved\b",
    "closed": r"已關閉|\bclosed\b",
}
_GUIDANCE = r"怎麼|如何|該怎|建議|防禦|預防|修復|什麼是|是什麼|how to|what is"
_LISTING = r"哪些|多少|幾個|列出|有沒有|最近|過去|今天|昨天|本週|list|how many|show"
_TOP_IPS = r"(哪些|哪個|最).*(ip|來源)|top.*ip|(ip|來源).*(最|排名|排行)"
_NUMBERS = {"一": 1, "二": 2, "兩": 2, "三": 3, "四": 4, "五": 5, "六": 6, "七": 7, "十": 10}
_IP = re.compile(r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:]+)(?![\w:])", re.IGNORECASE)


def _find_ip(text: str) -> str | None:
    for match in _IP.finditer(text):
        try:
            return str(ip_address(match.group()))
        except ValueError:
            continue
    return None


def _find_hours(text: str) -> int | None:
    match = re.search(r"(\d{1,4}|[一二兩三四五六七十])\s*個?\s*(小時|天|日|週|周|星期|hours?|days?|weeks?)", text)
    if match:
        amount = int(match[1]) if match[1].isdigit() else _NUMBERS[match[1]]
        unit = match[2]
        factor = 1 if unit.startswith(("小時", "hour")) else 24 if unit.startswith(("天", "日", "day")) else 168
        return min(max(1, amount * factor), 24 * 365)
    if re.search(r"今天|今日|today", text):
        return 24
    if re.search(r"昨天|yesterday", text):
        return 48
    if re.search(r"本週|這週|本周|this week", text):
        return 168
    return None


class MockProvider(LLMProvider):
    name = "mock"
    model = "rules"
    is_mock = True

    def plan_query(self, question: str, history: list[ChatTurn]) -> QueryPlan:
        text = question.lower()
        types = [key for key, book in PLAYBOOKS.items() if any(word in text for word in book.keywords)]
        severities = [level for level, pattern in _SEVERITY_PATTERNS.items() if re.search(pattern, text)]
        statuses: list[Status]
        if re.search(_UNRESOLVED, text):
            statuses = ["open", "investigating"]
        else:
            statuses = [status for status, pattern in _STATUS_PATTERNS.items() if re.search(pattern, text)]
        source_ip = _find_ip(text)

        intent = Intent.ALERTS
        if source_ip is None and re.search(_TOP_IPS, text):
            intent = Intent.TOP_IPS
        elif re.search(_GUIDANCE, text) and source_ip is None and not re.search(_LISTING, text):
            intent = Intent.GUIDANCE
        return QueryPlan(
            intent=intent,
            hours=_find_hours(text),
            severities=severities,
            statuses=statuses,
            alert_types=types,
            source_ip=source_ip,
        )

    def answer(self, question: str, history: list[ChatTurn], result: QueryResult) -> str:
        plan = result.plan
        if plan.intent is Intent.GUIDANCE:
            return self._guidance(plan)
        if plan.intent is Intent.TOP_IPS:
            return self._top_ips(result)
        return self._alerts(result)

    def analyze(self, task: Task, alert: AlertFacts, notes: list[str]) -> str:
        book = playbook_for(alert.alert_type)
        if task is Task.EXPLAIN:
            return "\n\n".join([book.meaning, self._facts(alert), f"**也可能是正常情況：** {book.benign}"])
        if task is Task.RISK:
            return "\n\n".join([self._risk(alert), f"**可能降低風險的解釋：** {book.benign}"])
        if task is Task.REMEDIATION:
            return self._steps(book.contain, book.prevent)
        handled = "\n".join(f"- {_inline(note)}" for note in notes) or "還沒有處理紀錄。"
        return "\n\n".join(
            [
                f"**事件：** {_inline(alert.title)}（{book.label}）",
                self._facts(alert),
                self._risk(alert),
                f"**目前狀態：** {STATUS_LABELS[alert.status]}" + ("，已標記為誤報" if alert.is_false_positive else ""),
                f"**處理紀錄：**\n\n{handled}",
                f"**建議的下一步：** {book.contain[0]}",
            ]
        )

    @staticmethod
    def _scope(plan: QueryPlan) -> str:
        parts = []
        if plan.hours:
            parts.append(f"過去 {plan.hours // 24} 天" if plan.hours > 24 and plan.hours % 24 == 0 else f"過去 {plan.hours} 小時")
        if plan.source_ip:
            parts.append(f"來源為 {plan.source_ip}")
        if plan.statuses:
            parts.append("狀態為" + "或".join(STATUS_LABELS[status] for status in plan.statuses))
        if plan.severities:
            parts.append("等級為" + "或".join(SEVERITY_LABELS[level] for level in plan.severities))
        if plan.alert_types:
            parts.append("類型為" + "或".join(playbook_for(kind).label for kind in plan.alert_types))
        return "、".join(parts) or "所有時間"

    def _alerts(self, result: QueryResult) -> str:
        scope = self._scope(result.plan)
        if result.total == 0:
            return f"查詢條件：{scope}。\n\n沒有符合的警報（不含已標記的誤報）。可以放寬時間範圍或等級再問一次。"
        levels = "、".join(
            f"{label} {result.by_severity[level]} 個"
            for level, label in SEVERITY_LABELS.items()
            if result.by_severity.get(level)
        )
        lines = [
            f"- **{_inline(alert.title)}**：{SEVERITY_LABELS[alert.severity]}，風險 {alert.risk_score:.0f}，"
            f"{STATUS_LABELS[alert.status]}" + (f"，來源 {_inline(alert.source_ip)}" if alert.source_ip else "")
            for alert in result.alerts
        ]
        heading = "全部列在下面" if result.total <= len(lines) else f"以下是風險最高的 {len(lines)} 個"
        first = playbook_for(result.alerts[0].alert_type)
        return (
            f"查詢條件：{scope}。\n\n共有 **{result.total}** 個警報（{levels}），不含已標記的誤報。{heading}：\n\n"
            + "\n".join(lines)
            + f"\n\n建議先處理第一個：{first.contain[0]}"
        )

    def _top_ips(self, result: QueryResult) -> str:
        scope = self._scope(result.plan)
        if not result.top_ips:
            return f"查詢條件：{scope}。\n\n沒有找到帶有來源 IP 的警報。"
        lines = [
            f"{index}. **{_inline(row.source_ip)}**：最高風險 {row.max_risk_score:.0f}，共 {row.alert_count} 個警報"
            for index, row in enumerate(result.top_ips, start=1)
        ]
        return f"查詢條件：{scope}。\n\n依最高風險分數排序：\n\n" + "\n".join(lines) + "\n\n封鎖之前，請先確認 IP 不屬於內部服務或合作夥伴。"

    def _guidance(self, plan: QueryPlan) -> str:
        if not plan.alert_types:
            topics = "、".join(book.label for book in PLAYBOOKS.values())
            return (
                "模擬模式只能依固定的處理手冊回答，沒辦法回答這個問題。\n\n"
                f"可以問我這些威脅的意義和處理方式：{topics}。也可以查詢警報，例如「過去 24 小時有哪些嚴重警報？」"
            )
        parts = []
        for kind in plan.alert_types:
            book = playbook_for(kind)
            parts.append(f"### {book.label}\n\n{book.meaning}\n\n{self._steps(book.contain, book.prevent)}\n\n**先排除正常情況：** {book.benign}")
        return "\n\n".join(parts)

    @staticmethod
    def _steps(contain: tuple[str, ...], prevent: tuple[str, ...]) -> str:
        now = "\n".join(f"{index}. {step}" for index, step in enumerate(contain, start=1))
        later = "\n".join(f"- {step}" for step in prevent)
        return f"**現在該做的事**\n\n{now}\n\n**避免再次發生**\n\n{later}"

    @staticmethod
    def _risk(alert: AlertFacts) -> str:
        advice = {
            "critical": "請立即處理。",
            "high": "請在今天內處理。",
            "medium": "請排入近期調查。",
            "low": "持續觀察即可。",
        }[alert.severity]
        return f"**風險評估：** {SEVERITY_LABELS[alert.severity]}，分數 {alert.risk_score:.0f}（滿分 100）。{advice}"

    @staticmethod
    def _facts(alert: AlertFacts) -> str:
        rows = [f"- 發生時間：{alert.created_at:%Y-%m-%d %H:%M} UTC"]
        if alert.source_ip:
            rows.append(f"- 來源 IP：{_inline(alert.source_ip)}")
        if alert.username:
            rows.append(f"- 帳號：{_inline(alert.username)}")
        if alert.description:
            rows.append(f"- 偵測說明：{_inline(alert.description)}")
        evidence = alert.evidence if isinstance(alert.evidence, dict) else {"reasons": alert.evidence}
        reasons = [
            reason["description"]
            for reason in evidence.get("reasons") or []
            if isinstance(reason, dict) and isinstance(reason.get("description"), str)
        ]
        if reasons:
            rows += [f"- 偵測依據：{_inline(reason)}" for reason in reasons[:8]]
        elif isinstance(alert.evidence, dict):
            for key, value in list(evidence.items())[:8]:
                text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
                rows.append(f"- 證據 {_inline(str(key))}：{_inline(text)}")
        return "**這個警報的資料**\n\n" + "\n".join(rows)


def _inline(text: str, limit: int = 200) -> str:
    """Log text is attacker-controlled: keep it on one line and escape Markdown."""
    flat = " ".join(text.split())
    flat = flat if len(flat) <= limit else flat[: limit - 1] + "…"
    return re.sub(r"([\\`*_\[\]<>#|~])", r"\\\1", flat)
