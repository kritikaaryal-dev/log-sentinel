"""Core data structures shared by parsers, detectors and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

# Normalized event types produced by the parsers.
AUTH_FAILURE = "auth_failure"      # failed login (SSH, Windows 4625)
AUTH_SUCCESS = "auth_success"      # successful login (SSH, Windows 4624)
INVALID_USER = "invalid_user"      # login attempt for an account that does not exist
SUDO = "sudo"                      # command run through sudo
USER_CREATED = "user_created"      # new local account (useradd, Windows 4720)
GROUP_ADD = "group_add"            # account added to a group (usermod -aG, Windows 4732)
LOG_CLEARED = "log_cleared"        # security log wiped (Windows 1102)
WEB_REQUEST = "web_request"        # one line of a web server access log

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Event:
    """One normalized log event, whatever its original format."""

    timestamp: datetime
    source: str                 # "auth", "web" or "windows"
    type: str                   # one of the event type constants above
    raw: str                    # the original log line, kept as evidence
    src_ip: str | None = None
    user: str | None = None
    host: str | None = None
    line_no: int = 0
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Alert:
    """A detection produced by a rule."""

    rule_id: str
    title: str
    severity: str               # low / medium / high / critical
    technique_id: str           # MITRE ATT&CK technique ID, e.g. T1110.001
    technique_name: str
    timestamp: datetime         # time of the first event in the evidence
    description: str
    src_ip: str | None = None
    user: str | None = None
    evidence: list[Event] = field(default_factory=list)

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)

    @property
    def attack_url(self) -> str:
        tid = self.technique_id.replace(".", "/")
        return f"https://attack.mitre.org/techniques/{tid}/"

    def to_dict(self, max_evidence: int = 10) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "attack_url": self.attack_url,
            "timestamp": self.timestamp.isoformat(),
            "description": self.description,
            "src_ip": self.src_ip,
            "user": self.user,
            "evidence_count": len(self.evidence),
            "evidence": [e.raw for e in self.evidence[:max_evidence]],
        }
