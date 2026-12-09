"""Data structures shared by the parsers, detectors and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ["critical", "high", "medium", "low"]


@dataclass
class LogEvent:
    """One security-relevant line from a log file."""

    timestamp: datetime
    kind: str  # "failed_login", "invalid_user", "accepted_login" or "http"
    ip: str | None = None
    user: str | None = None
    # SSH-specific
    invalid_user: bool = False  # the username doesn't exist on the server
    auth_method: str | None = None  # "password", "publickey", ...
    # Web-specific
    method: str | None = None
    path: str | None = None
    status: int | None = None
    user_agent: str | None = None
    # Where it came from, so alerts can point back to the evidence
    source_file: str = ""
    line_no: int = 0
    raw: str = ""


@dataclass
class Alert:
    """Something suspicious that a detection rule found."""

    rule: str
    severity: str  # one of SEVERITIES
    title: str
    description: str
    ip: str | None
    first_seen: datetime
    last_seen: datetime
    count: int
    mitre: str  # MITRE ATT&CK technique, e.g. "T1110.001 Brute Force: Password Guessing"
    evidence: list[str] = field(default_factory=list)

    @property
    def severity_rank(self) -> int:
        return SEVERITIES.index(self.severity)


@dataclass
class ParseStats:
    total_lines: int = 0
    parsed: int = 0  # turned into security events
    ignored: int = 0  # recognised, but nothing security-relevant (e.g. cron jobs)
    unrecognised: int = 0  # didn't match any known format
