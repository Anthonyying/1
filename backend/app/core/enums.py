"""共用列舉值，定義見 docs/modules.md。"""

from enum import StrEnum


class RoleName(StrEnum):
    ADMIN = "admin"
    USER = "user"


class SourceType(StrEnum):
    LINUX_SYSLOG = "linux_syslog"
    SSH = "ssh"
    WEB = "web"
    WINDOWS = "windows"
    GENERIC = "generic"


class LogCategory(StrEnum):
    AUTH = "auth"
    WEB = "web"
    SYSTEM = "system"
    NETWORK = "network"
    PROCESS = "process"
    OTHER = "other"


class LogOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class BatchStatus(StrEnum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"


class EventType(StrEnum):
    BRUTE_FORCE = "brute_force"
    ANOMALOUS_LOGIN = "anomalous_login"
    SUSPICIOUS_IP = "suspicious_ip"
    REQUEST_FLOOD = "request_flood"
    TRAFFIC_ANOMALY = "traffic_anomaly"
    BEHAVIOR_ANOMALY = "behavior_anomaly"


class Detector(StrEnum):
    RULE = "rule"
    ML = "ml"
    HYBRID = "hybrid"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    CLOSED = "closed"


class NoteKind(StrEnum):
    NOTE = "note"
    STATUS_CHANGE = "status_change"
    ASSIGNMENT = "assignment"
    FALSE_POSITIVE = "false_positive"


class EntityType(StrEnum):
    IP = "ip"
    USER = "user"


class AnalysisKind(StrEnum):
    QUERY = "query"
    EVENT = "event"
    LOGS = "logs"


class ReportType(StrEnum):
    DAILY = "daily"
    THREAT = "threat"
    ABNORMAL_LOGIN = "abnormal_login"
    IP_RISK = "ip_risk"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
