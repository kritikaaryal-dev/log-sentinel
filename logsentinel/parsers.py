"""Log parsers. Each parser turns raw log lines into normalized Event objects.

Supported formats
-----------------
* auth    - Linux /var/log/auth.log or /var/log/secure (classic syslog or ISO timestamps)
* web     - Apache / Nginx access logs in "combined" or "common" format
* windows - Windows Security events exported to CSV by scripts/export-windows-events.ps1
"""

from __future__ import annotations

import csv
import io
import re
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator

from .models import (
    AUTH_FAILURE, AUTH_SUCCESS, GROUP_ADD, INVALID_USER, LOG_CLEARED,
    SUDO, USER_CREATED, WEB_REQUEST, Event,
)

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

_FRACTION = re.compile(r"(\.\d{6})\d+")


def parse_iso(value: str) -> datetime:
    """Parse an ISO 8601 timestamp and return a naive local datetime.

    Handles PowerShell's 7-digit fractions and a trailing 'Z', which older
    Python versions reject.
    """
    value = value.strip().replace("Z", "+00:00")
    value = _FRACTION.sub(r"\1", value)
    return datetime.fromisoformat(value).replace(tzinfo=None)


# --------------------------------------------------------------------------- #
# Linux auth.log
# --------------------------------------------------------------------------- #

# "Dec  3 18:40:01 host sshd[123]: message"
_SYSLOG_CLASSIC = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<msg>.*)$"
)
# "2026-12-03T18:40:01.123456-06:00 host sshd[123]: message" (Ubuntu 24.04+)
_SYSLOG_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(?P<host>\S+) (?P<msg>.*)$"
)

_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
_AUTH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (AUTH_FAILURE, re.compile(
        r"sshd\[\d+\]: Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
        r"(?P<invalid>invalid user )?(?P<user>\S+) from " + _IP)),
    (AUTH_SUCCESS, re.compile(
        r"sshd\[\d+\]: Accepted (?P<method>\S+) for (?P<user>\S+) from " + _IP)),
    (INVALID_USER, re.compile(
        r"sshd\[\d+\]: Invalid user (?P<user>\S*) from " + _IP)),
    (SUDO, re.compile(
        r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : .*?USER=(?P<runas>\S+) ; COMMAND=(?P<cmd>.+)$")),
    (USER_CREATED, re.compile(
        r"useradd\[\d+\]: new user: name=(?P<user>[^,\s]+)")),
    (GROUP_ADD, re.compile(
        # usermod also logs "to shadow group" for the same change; match only one line.
        r"usermod\[\d+\]: add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")),
    (GROUP_ADD, re.compile(
        r"gpasswd\[\d+\]: user (?P<user>\S+) added by \S+ to group (?P<group>\S+)")),
]


def _classic_time(ts: str, year: int) -> datetime:
    # Syslog has no year. Collapse double spaces ("Dec  3") before parsing.
    return datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")


def parse_auth(lines: Iterable[str], year: int | None = None) -> Iterator[Event]:
    """Parse Linux auth.log lines. Lines that carry no security signal are skipped."""
    year = year or datetime.now().year
    for line_no, line in enumerate(lines, 1):
        line = line.rstrip("\n")
        m = _SYSLOG_ISO.match(line) or _SYSLOG_CLASSIC.match(line)
        if not m:
            continue
        try:
            ts = (parse_iso(m["ts"]) if m["ts"][0].isdigit()
                  else _classic_time(m["ts"], year))
        except ValueError:
            continue
        msg = m["msg"]
        for etype, pattern in _AUTH_PATTERNS:
            hit = pattern.search(msg)
            if not hit:
                continue
            groups = hit.groupdict()
            extra = {k: v for k, v in groups.items()
                     if k not in ("user", "ip") and v is not None}
            if groups.get("invalid"):
                extra["invalid_user"] = True
            yield Event(
                timestamp=ts, source="auth", type=etype, raw=line,
                src_ip=groups.get("ip"), user=groups.get("user"),
                host=m["host"], line_no=line_no, extra=extra,
            )
            break


# --------------------------------------------------------------------------- #
# Web server access logs (Apache / Nginx)
# --------------------------------------------------------------------------- #

_WEB = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<authuser>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)


def parse_web(lines: Iterable[str]) -> Iterator[Event]:
    """Parse Apache/Nginx combined or common log format."""
    for line_no, line in enumerate(lines, 1):
        line = line.rstrip("\n")
        m = _WEB.match(line)
        if not m:
            continue
        try:
            ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
        except ValueError:
            continue
        user = m["authuser"] if m["authuser"] != "-" else None
        yield Event(
            timestamp=ts, source="web", type=WEB_REQUEST, raw=line,
            src_ip=m["ip"], user=user, line_no=line_no,
            extra={
                "method": m["method"],
                "path": m["path"],
                "status": int(m["status"]),
                "agent": m["agent"] or "",
            },
        )


# --------------------------------------------------------------------------- #
# Windows Security events (CSV from scripts/export-windows-events.ps1)
# --------------------------------------------------------------------------- #

WINDOWS_COLUMNS = ["TimeCreated", "EventID", "Computer", "User",
                   "SourceIP", "LogonType", "Group", "Actor"]

_WIN_TYPES = {
    4625: AUTH_FAILURE,
    4624: AUTH_SUCCESS,
    4720: USER_CREATED,
    4732: GROUP_ADD,
    1102: LOG_CLEARED,
}

# Logon types worth tracking: 2 interactive, 3 network, 7 unlock, 10 RDP, 11 cached.
_HUMAN_LOGON_TYPES = {"2", "3", "7", "10", "11"}


def _clean(value: str | None) -> str | None:
    value = (value or "").strip()
    return None if value in ("", "-") else value


def parse_windows(lines: Iterable[str]) -> Iterator[Event]:
    """Parse the CSV produced by export-windows-events.ps1."""
    reader = csv.DictReader(io.StringIO("".join(lines)))
    for line_no, row in enumerate(reader, 2):  # line 1 is the header
        try:
            event_id = int(row.get("EventID") or 0)
            ts = parse_iso(row.get("TimeCreated") or "")
        except ValueError:
            continue
        etype = _WIN_TYPES.get(event_id)
        if etype is None:
            continue
        user = _clean(row.get("User"))
        ip = _clean(row.get("SourceIP"))
        logon_type = _clean(row.get("LogonType"))
        if etype in (AUTH_SUCCESS, AUTH_FAILURE):
            # Skip machine accounts (end with $) and service/system logons.
            if user and user.endswith("$"):
                continue
            if logon_type and logon_type not in _HUMAN_LOGON_TYPES:
                continue
            if ip in ("127.0.0.1", "::1"):
                ip = None
        raw = ",".join((row.get(c) or "") for c in WINDOWS_COLUMNS)
        yield Event(
            timestamp=ts, source="windows", type=etype, raw=raw,
            src_ip=ip, user=user, host=_clean(row.get("Computer")), line_no=line_no,
            extra={k: v for k, v in {
                "event_id": event_id,
                "logon_type": logon_type,
                "group": _clean(row.get("Group")),
                "actor": _clean(row.get("Actor")),
            }.items() if v is not None},
        )


# --------------------------------------------------------------------------- #
# Format detection
# --------------------------------------------------------------------------- #

def detect_format(path: Path, sample: list[str]) -> str:
    """Guess a file's format from its extension and first lines."""
    first = sample[0].lstrip('﻿"') if sample else ""
    if path.suffix.lower() == ".csv" or first.startswith("TimeCreated"):
        return "windows"
    lines = [s for s in sample if s.strip()]
    if lines and sum(bool(_WEB.match(s)) for s in lines) >= len(lines) / 2:
        return "web"
    return "auth"


def load_events(path: Path, fmt: str = "auto", year: int | None = None) -> tuple[str, list[Event]]:
    """Read a log file and return (detected format, events)."""
    # utf-8-sig drops the byte-order mark PowerShell 5 adds to exported CSVs.
    with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        lines = fh.readlines()
    if fmt == "auto":
        fmt = detect_format(path, lines[:20])
    if fmt == "auth":
        events = list(parse_auth(lines, year=year))
    elif fmt == "web":
        events = list(parse_web(lines))
    elif fmt == "windows":
        events = list(parse_windows(lines))
    else:
        raise ValueError(f"Unknown log format: {fmt}")
    return fmt, events
