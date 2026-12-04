"""Detection rules. Each rule takes the full, time-sorted event list and returns alerts.

Every rule is mapped to a MITRE ATT&CK technique. Thresholds come from the
config dict (see DEFAULT_CONFIG) and can be overridden with --config.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from datetime import timedelta
from typing import Callable
from urllib.parse import unquote_plus

from .models import (
    AUTH_FAILURE, AUTH_SUCCESS, GROUP_ADD, INVALID_USER, LOG_CLEARED,
    SUDO, USER_CREATED, WEB_REQUEST, Alert, Event,
)

DEFAULT_CONFIG: dict = {
    "brute_force": {"threshold": 5, "window_seconds": 60},
    "password_spray": {"distinct_users": 5, "window_seconds": 600},
    "brute_force_success": {"min_failures": 5, "lookback_seconds": 3600},
    "off_hours": {"enabled": True, "start_hour": 7, "end_hour": 19, "weekends": True},
    "web_dir_scan": {"threshold": 20, "window_seconds": 60},
    "privileged_groups": ["sudo", "wheel", "admin", "root", "administrators",
                          "domain admins", "enterprise admins", "remote desktop users"],
    "allowlist_ips": [],
}

Rule = Callable[[list[Event], dict], list[Alert]]
RULES: list[Rule] = []


def rule(func: Rule) -> Rule:
    """Register a detection rule."""
    RULES.append(func)
    return func


def _bursts(events: list[Event], window: timedelta,
            is_hot: Callable[[deque], bool]) -> list[list[Event]]:
    """Group events into bursts where a sliding window meets a condition.

    Returns one evidence list per burst. A burst ends when no qualifying
    event follows within `window` of the burst's last event.
    """
    bursts: list[list[Event]] = []
    win: deque[Event] = deque()
    current: list[Event] | None = None
    for ev in events:
        win.append(ev)
        while win and ev.timestamp - win[0].timestamp > window:
            win.popleft()
        if current is not None and ev.timestamp - current[-1].timestamp > window:
            current = None
        if is_hot(win):
            if current is None:
                current = list(win)
                bursts.append(current)
            elif current[-1] is not ev:
                current.append(ev)
    return bursts


def _by_ip(events: list[Event], *types: str) -> dict[str, list[Event]]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if ev.type in types and ev.src_ip:
            grouped[ev.src_ip].append(ev)
    return grouped


def _span(evidence: list[Event]) -> str:
    seconds = int((evidence[-1].timestamp - evidence[0].timestamp).total_seconds())
    return f"{seconds // 60}m {seconds % 60}s" if seconds >= 60 else f"{seconds}s"


# --------------------------------------------------------------------------- #
# Authentication rules
# --------------------------------------------------------------------------- #

@rule
def brute_force(events: list[Event], cfg: dict) -> list[Alert]:
    c = cfg["brute_force"]
    window = timedelta(seconds=c["window_seconds"])
    alerts = []
    for ip, fails in _by_ip(events, AUTH_FAILURE).items():
        for burst in _bursts(fails, window, lambda w: len(w) >= c["threshold"]):
            users = sorted({e.user for e in burst if e.user})
            alerts.append(Alert(
                rule_id="LS-AUTH-001", title="Brute-force login attempts",
                severity="high", technique_id="T1110.001",
                technique_name="Brute Force: Password Guessing",
                timestamp=burst[0].timestamp, src_ip=ip,
                user=users[0] if len(users) == 1 else None,
                description=(f"{len(burst)} failed logins from {ip} in {_span(burst)} "
                             f"against {len(users)} account(s): {', '.join(users[:5])}"),
                evidence=burst,
            ))
    return alerts


@rule
def password_spray(events: list[Event], cfg: dict) -> list[Alert]:
    c = cfg["password_spray"]
    window = timedelta(seconds=c["window_seconds"])
    alerts = []
    for ip, fails in _by_ip(events, AUTH_FAILURE).items():
        hot = lambda w: len({e.user for e in w if e.user}) >= c["distinct_users"]
        for burst in _bursts(fails, window, hot):
            users = sorted({e.user for e in burst if e.user})
            alerts.append(Alert(
                rule_id="LS-AUTH-002", title="Password spraying / user enumeration",
                severity="high", technique_id="T1110.003",
                technique_name="Brute Force: Password Spraying",
                timestamp=burst[0].timestamp, src_ip=ip,
                description=(f"{ip} tried {len(users)} different accounts in {_span(burst)}: "
                             f"{', '.join(users[:8])}{' ...' if len(users) > 8 else ''}"),
                evidence=burst,
            ))
    return alerts


@rule
def brute_force_success(events: list[Event], cfg: dict) -> list[Alert]:
    """A successful login from an IP that just failed many times: likely compromise."""
    c = cfg["brute_force_success"]
    lookback = timedelta(seconds=c["lookback_seconds"])
    fails = _by_ip(events, AUTH_FAILURE)
    alerts = []
    for ev in events:
        if ev.type != AUTH_SUCCESS or not ev.src_ip:
            continue
        prior = [f for f in fails.get(ev.src_ip, [])
                 if ev.timestamp - lookback <= f.timestamp <= ev.timestamp]
        if len(prior) >= c["min_failures"]:
            alerts.append(Alert(
                rule_id="LS-AUTH-003", title="Successful login after brute force",
                severity="critical", technique_id="T1110",
                technique_name="Brute Force",
                timestamp=ev.timestamp, src_ip=ev.src_ip, user=ev.user,
                description=(f"Account '{ev.user}' logged in from {ev.src_ip} after "
                             f"{len(prior)} failed attempts. Treat the account as compromised."),
                evidence=prior[-9:] + [ev],
            ))
    return alerts


@rule
def off_hours_login(events: list[Event], cfg: dict) -> list[Alert]:
    c = cfg["off_hours"]
    if not c.get("enabled", True):
        return []
    seen: set[tuple] = set()
    alerts = []
    for ev in events:
        if ev.type != AUTH_SUCCESS:
            continue
        ts = ev.timestamp
        weekend = c.get("weekends", True) and ts.weekday() >= 5
        if not weekend and c["start_hour"] <= ts.hour < c["end_hour"]:
            continue
        key = (ev.user, ev.src_ip, ts.date())
        if key in seen:
            continue
        seen.add(key)
        when = "on a weekend" if weekend else f"at {ts:%H:%M}"
        alerts.append(Alert(
            rule_id="LS-AUTH-004", title="Login outside business hours",
            severity="low", technique_id="T1078", technique_name="Valid Accounts",
            timestamp=ts, src_ip=ev.src_ip, user=ev.user,
            description=f"'{ev.user}' logged in {when} from {ev.src_ip or 'local console'}.",
            evidence=[ev],
        ))
    return alerts


# --------------------------------------------------------------------------- #
# Account and privilege rules
# --------------------------------------------------------------------------- #

_RISKY_SUDO = re.compile(
    r"(^|/)(bash|sh|zsh|dash|su|passwd|visudo|chpasswd)(\s|$)|/etc/(shadow|sudoers)|"
    r"chmod\s+[0-7]*[4-7][0-7]{3}\b|chmod\s+u\+s"
)


@rule
def risky_sudo(events: list[Event], cfg: dict) -> list[Alert]:
    alerts = []
    for ev in events:
        if ev.type == SUDO and _RISKY_SUDO.search(ev.extra.get("cmd", "")):
            alerts.append(Alert(
                rule_id="LS-PRIV-001", title="Risky command run with sudo",
                severity="medium", technique_id="T1548.003",
                technique_name="Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                timestamp=ev.timestamp, user=ev.user,
                description=(f"'{ev.user}' ran as {ev.extra.get('runas', 'root')}: "
                             f"{ev.extra.get('cmd', '').strip()}"),
                evidence=[ev],
            ))
    return alerts


@rule
def account_created(events: list[Event], cfg: dict) -> list[Alert]:
    alerts = []
    for ev in events:
        if ev.type == USER_CREATED:
            actor = ev.extra.get("actor")
            alerts.append(Alert(
                rule_id="LS-PRIV-002", title="New local account created",
                severity="medium", technique_id="T1136.001",
                technique_name="Create Account: Local Account",
                timestamp=ev.timestamp, user=ev.user,
                description=(f"Account '{ev.user}' was created on {ev.host or 'host'}"
                             f"{f' by {actor}' if actor else ''}. Confirm it was approved."),
                evidence=[ev],
            ))
    return alerts


@rule
def privileged_group_add(events: list[Event], cfg: dict) -> list[Alert]:
    privileged = {g.lower() for g in cfg["privileged_groups"]}
    alerts = []
    for ev in events:
        group = (ev.extra.get("group") or "").lower()
        if ev.type == GROUP_ADD and group in privileged:
            alerts.append(Alert(
                rule_id="LS-PRIV-003", title="Account added to privileged group",
                severity="high", technique_id="T1098",
                technique_name="Account Manipulation",
                timestamp=ev.timestamp, user=ev.user,
                description=f"'{ev.user}' was added to the '{ev.extra.get('group')}' group.",
                evidence=[ev],
            ))
    return alerts


@rule
def new_admin_account(events: list[Event], cfg: dict) -> list[Alert]:
    """An account created and made admin within 10 minutes: classic backdoor pattern."""
    privileged = {g.lower() for g in cfg["privileged_groups"]}
    created = {ev.user.lower(): ev for ev in events if ev.type == USER_CREATED and ev.user}
    alerts = []
    for ev in events:
        if ev.type != GROUP_ADD or not ev.user:
            continue
        origin = created.get(ev.user.lower())
        group = (ev.extra.get("group") or "").lower()
        if origin and group in privileged and \
                timedelta(0) <= ev.timestamp - origin.timestamp <= timedelta(minutes=10):
            alerts.append(Alert(
                rule_id="LS-PRIV-004", title="New account immediately given admin rights",
                severity="critical", technique_id="T1136.001",
                technique_name="Create Account: Local Account",
                timestamp=origin.timestamp, user=ev.user,
                description=(f"'{ev.user}' was created and added to '{ev.extra.get('group')}' "
                             f"within {_span([origin, ev])}. Possible backdoor account."),
                evidence=[origin, ev],
            ))
    return alerts


@rule
def log_cleared(events: list[Event], cfg: dict) -> list[Alert]:
    alerts = []
    for ev in events:
        if ev.type == LOG_CLEARED:
            actor = ev.extra.get("actor") or "unknown user"
            alerts.append(Alert(
                rule_id="LS-EVADE-001", title="Security log cleared",
                severity="critical", technique_id="T1070.001",
                technique_name="Indicator Removal: Clear Windows Event Logs",
                timestamp=ev.timestamp, user=actor,
                description=f"The Security log on {ev.host or 'host'} was cleared by {actor}.",
                evidence=[ev],
            ))
    return alerts


# --------------------------------------------------------------------------- #
# Web rules
# --------------------------------------------------------------------------- #

WEB_ATTACK_PATTERNS: dict[str, re.Pattern[str]] = {
    "SQL injection": re.compile(
        r"(\bunion\b.{0,40}\bselect\b|'\s*or\s*'?\d+'?\s*=\s*'?\d|\bor\s+1\s*=\s*1\b|"
        r"\bsleep\s*\(\s*\d+\s*\)|benchmark\s*\(|information_schema|;\s*drop\s+table|'\s*--)",
        re.I),
    "Cross-site scripting": re.compile(
        r"(<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*svg|<\s*img[^>]+src|alert\s*\()",
        re.I),
    "Path traversal": re.compile(
        r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|/proc/self/environ)", re.I),
    "Command injection": re.compile(
        r"(;|\||`|\$\(|&&)\s*(cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping)\b", re.I),
    "Sensitive file probe": re.compile(
        r"(/\.env\b|/\.git/|wp-config\.php|/\.aws/|/\.ssh/|id_rsa|/server-status|/phpinfo\.php)",
        re.I),
}

SCANNER_AGENTS = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|ffuf|feroxbuster|"
    r"wpscan|nuclei|acunetix|nessus|openvas|hydra|wfuzz)", re.I)


def _decoded_path(ev: Event) -> str:
    path = ev.extra.get("path", "")
    return unquote_plus(unquote_plus(path))  # attackers often double-encode


@rule
def web_attacks(events: list[Event], cfg: dict) -> list[Alert]:
    hits: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for ev in events:
        if ev.type != WEB_REQUEST:
            continue
        path = _decoded_path(ev)
        for name, pattern in WEB_ATTACK_PATTERNS.items():
            if pattern.search(path):
                hits[(ev.src_ip or "?", name)].append(ev)
    alerts = []
    for (ip, name), evidence in hits.items():
        ok = [e for e in evidence if 200 <= e.extra.get("status", 0) < 300]
        note = (f" {len(ok)} request(s) got a 2xx response: check whether the attack worked."
                if ok else " All requests were rejected or failed.")
        alerts.append(Alert(
            rule_id="LS-WEB-001", title=f"Web attack: {name}",
            severity="high" if ok or name != "Sensitive file probe" else "medium",
            technique_id="T1190", technique_name="Exploit Public-Facing Application",
            timestamp=evidence[0].timestamp, src_ip=ip,
            description=f"{len(evidence)} {name.lower()} request(s) from {ip}.{note}",
            evidence=evidence,
        ))
    return alerts


@rule
def scanner_user_agent(events: list[Event], cfg: dict) -> list[Alert]:
    hits: dict[str, list[Event]] = defaultdict(list)
    tools: dict[str, set[str]] = defaultdict(set)
    for ev in events:
        if ev.type == WEB_REQUEST:
            m = SCANNER_AGENTS.search(ev.extra.get("agent", ""))
            if m:
                hits[ev.src_ip or "?"].append(ev)
                tools[ev.src_ip or "?"].add(m.group(1).lower())
    return [Alert(
        rule_id="LS-WEB-002", title="Security scanner detected",
        severity="medium", technique_id="T1595.002",
        technique_name="Active Scanning: Vulnerability Scanning",
        timestamp=evidence[0].timestamp, src_ip=ip,
        description=(f"{len(evidence)} request(s) from {ip} identify as "
                     f"{', '.join(sorted(tools[ip]))}."),
        evidence=evidence,
    ) for ip, evidence in hits.items()]


@rule
def web_directory_scan(events: list[Event], cfg: dict) -> list[Alert]:
    c = cfg["web_dir_scan"]
    window = timedelta(seconds=c["window_seconds"])
    not_found: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if ev.type == WEB_REQUEST and ev.extra.get("status") == 404 and ev.src_ip:
            not_found[ev.src_ip].append(ev)
    alerts = []
    for ip, evs in not_found.items():
        for burst in _bursts(evs, window, lambda w: len(w) >= c["threshold"]):
            alerts.append(Alert(
                rule_id="LS-WEB-003", title="Directory brute-force scan",
                severity="medium", technique_id="T1595.003",
                technique_name="Active Scanning: Wordlist Scanning",
                timestamp=burst[0].timestamp, src_ip=ip,
                description=f"{len(burst)} 'not found' responses for {ip} in {_span(burst)}.",
                evidence=burst,
            ))
    return alerts


# --------------------------------------------------------------------------- #
# Runner
# --------------------------------------------------------------------------- #

def merge_config(user_cfg: dict | None) -> dict:
    """Overlay a user config on the defaults (one level deep)."""
    cfg = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULT_CONFIG.items()}
    for key, value in (user_cfg or {}).items():
        if isinstance(value, dict) and isinstance(cfg.get(key), dict):
            cfg[key].update(value)
        else:
            cfg[key] = value
    return cfg


def run_detections(events: list[Event], cfg: dict | None = None) -> list[Alert]:
    """Run every registered rule and return alerts, most severe and earliest first."""
    cfg = merge_config(cfg)
    allow = set(cfg.get("allowlist_ips") or [])
    events = sorted((e for e in events if e.src_ip not in allow), key=lambda e: e.timestamp)
    alerts: list[Alert] = []
    for r in RULES:
        alerts.extend(r(events, cfg))
    alerts.sort(key=lambda a: (-a.severity_rank, a.timestamp))
    return alerts
