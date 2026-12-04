"""Generate realistic sample logs with normal activity plus embedded attacks.

Run:  python samples/generate_samples.py
Writes auth.log, access.log and windows_security.csv next to this script.

All attacker IPs come from the documentation ranges (RFC 5737), so the
samples never point at a real host. Output is the same every run (fixed seed).
"""

from __future__ import annotations

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent
rng = random.Random(42)
DAY1 = datetime(2026, 11, 30)          # a Monday
HOST = "linux-victim"
STAFF = {"alice": "10.0.50.21", "bob": "10.0.50.25", "carol": "10.0.50.31"}


# --------------------------------------------------------------------------- #
# auth.log
# --------------------------------------------------------------------------- #

def syslog(ts: datetime, msg: str) -> tuple[datetime, str]:
    return ts, f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {HOST} {msg}"


def pid() -> int:
    return rng.randint(1000, 65000)


def auth_log() -> list[str]:
    lines: list[tuple[datetime, str]] = []

    # Normal work: staff log in during business hours, sometimes mistype once.
    for day in range(2):
        for user, ip in STAFF.items():
            ts = DAY1 + timedelta(days=day, hours=rng.randint(8, 10), minutes=rng.randint(0, 59))
            if rng.random() < 0.4:
                lines.append(syslog(ts - timedelta(seconds=20),
                    f"sshd[{pid()}]: Failed password for {user} from {ip} port {pid()} ssh2"))
            p = pid()
            lines.append(syslog(ts, f"sshd[{p}]: Accepted password for {user} from {ip} "
                                    f"port {pid()} ssh2"))
            lines.append(syslog(ts, f"sshd[{p}]: pam_unix(sshd:session): session opened "
                                    f"for user {user}(uid=1001) by (uid=0)"))
        ts = DAY1 + timedelta(days=day, hours=11, minutes=5)
        lines.append(syslog(ts, "sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
                                "COMMAND=/usr/bin/apt update"))
        for hour in range(0, 24, 1):
            ts = DAY1 + timedelta(days=day, hours=hour, minutes=17)
            lines.append(syslog(ts, f"CRON[{pid()}]: pam_unix(cron:session): session opened "
                                    f"for user root(uid=0) by (uid=0)"))

    # Attack 1: SSH brute force against root (T1110.001).
    t = DAY1 + timedelta(hours=14, minutes=2)
    for i in range(40):
        lines.append(syslog(t + timedelta(seconds=i * 2),
            f"sshd[{pid()}]: Failed password for root from 203.0.113.45 port {pid()} ssh2"))

    # Attack 2: password spraying with common usernames (T1110.003).
    t = DAY1 + timedelta(hours=16, minutes=30)
    for i, user in enumerate(["admin", "test", "oracle", "postgres", "ubuntu", "guest",
                              "ftpuser", "jenkins", "git", "support", "pi", "user"]):
        ts = t + timedelta(seconds=i * 20)
        p = pid()
        lines.append(syslog(ts, f"sshd[{p}]: Invalid user {user} from 198.51.100.23 port {pid()}"))
        lines.append(syslog(ts, f"sshd[{p}]: Failed password for invalid user {user} "
                                f"from 198.51.100.23 port {pid()} ssh2"))

    # Off-hours login by bob at 02:13 (T1078).
    ts = DAY1 + timedelta(days=1, hours=2, minutes=13)
    lines.append(syslog(ts, f"sshd[{pid()}]: Accepted publickey for bob from 10.0.50.25 "
                            f"port {pid()} ssh2: ED25519 SHA256:k3yF1ng3rpr1nt"))

    # Attack 3: brute force succeeds, then persistence and privilege escalation.
    t = DAY1 + timedelta(days=1, hours=13, minutes=40)
    for i in range(15):
        lines.append(syslog(t + timedelta(seconds=i * 3),
            f"sshd[{pid()}]: Failed password for deploy from 203.0.113.77 port {pid()} ssh2"))
    t += timedelta(seconds=50)
    lines.append(syslog(t, f"sshd[{pid()}]: Accepted password for deploy from 203.0.113.77 "
                           f"port {pid()} ssh2"))
    lines.append(syslog(t + timedelta(minutes=1),
        "sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash"))
    lines.append(syslog(t + timedelta(minutes=2), f"useradd[{pid()}]: new group: name=backdoor, GID=1005"))
    lines.append(syslog(t + timedelta(minutes=2),
        f"useradd[{pid()}]: new user: name=backdoor, UID=1005, GID=1005, "
        f"home=/home/backdoor, shell=/bin/bash, from=/dev/pts/1"))
    lines.append(syslog(t + timedelta(minutes=3), f"usermod[{pid()}]: add 'backdoor' to group 'sudo'"))
    lines.append(syslog(t + timedelta(minutes=3), f"usermod[{pid()}]: add 'backdoor' to shadow group 'sudo'"))

    lines.sort(key=lambda x: x[0])
    return [line for _, line in lines]


# --------------------------------------------------------------------------- #
# Web access.log (Nginx combined format)
# --------------------------------------------------------------------------- #

BROWSER = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")


def web(ts: datetime, ip: str, method: str, path: str, status: int,
        agent: str = BROWSER, size: int | None = None) -> tuple[datetime, str]:
    size = size if size is not None else rng.randint(200, 9000)
    return ts, (f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} -0600] "{method} {path} HTTP/1.1" '
                f'{status} {size} "-" "{agent}"')


def access_log() -> list[str]:
    lines: list[tuple[datetime, str]] = []
    pages = ["/", "/about", "/products", "/products?id=3", "/products?id=7", "/contact",
             "/static/app.css", "/static/app.js", "/login", "/search?q=laptop"]
    visitors = [f"10.0.50.{n}" for n in range(21, 40)] + ["192.0.2.10", "192.0.2.33"]

    for day in range(2):
        for _ in range(400):
            ts = DAY1 + timedelta(days=day, seconds=rng.randint(7 * 3600, 22 * 3600))
            path = rng.choice(pages)
            status = rng.choices([200, 304, 404], weights=[85, 12, 3])[0]
            lines.append(web(ts, rng.choice(visitors), "GET", path, status))

    # Attack 4: directory brute force with gobuster (T1595.003 + T1595.002).
    t = DAY1 + timedelta(hours=10, minutes=12)
    words = ["admin", "backup", "old", "test", "dev", "api", "config", "uploads", "db",
             "private", "tmp", "logs", "cgi-bin", "staging", "wp-admin", "phpmyadmin",
             "secret", "dashboard", "server-status", "console", "manager", "shell",
             "beta", "install", "setup", "debug", "files", "cache", "portal", "internal"]
    for i, word in enumerate(words):
        status = 200 if word == "admin" else 404
        lines.append(web(t + timedelta(milliseconds=i * 900), "198.51.100.88", "GET",
                         f"/{word}", status, "gobuster/3.6"))
    lines.append(web(t + timedelta(seconds=40), "198.51.100.88", "GET", "/.env", 404,
                     "gobuster/3.6"))
    lines.append(web(t + timedelta(seconds=41), "198.51.100.88", "GET", "/.git/config", 404,
                     "gobuster/3.6"))

    # Attack 5: SQL injection with sqlmap (T1190).
    t = DAY1 + timedelta(days=1, hours=9, minutes=3)
    payloads = [
        ("/products?id=3%27", 500),
        ("/products?id=3%27%20OR%20%271%27%3D%271", 200),
        ("/products?id=3%20UNION%20ALL%20SELECT%20NULL,NULL,NULL--%20-", 500),
        ("/products?id=3%20UNION%20ALL%20SELECT%20username,password,NULL%20FROM%20users--%20-", 200),
        ("/products?id=3%20AND%20SLEEP(5)", 200),
        ("/products?id=3%20AND%201=1%20AND%20(SELECT%20table_name%20FROM%20information_schema.tables)", 500),
    ]
    for i, (path, status) in enumerate(payloads):
        lines.append(web(t + timedelta(seconds=i * 4), "203.0.113.99", "GET", path, status,
                         "sqlmap/1.8.11#stable (https://sqlmap.org)"))

    # Attack 6: manual path traversal and XSS from a browser (T1190).
    t = DAY1 + timedelta(days=1, hours=15, minutes=20)
    lines.append(web(t, "192.0.2.150", "GET", "/download?file=../../../../etc/passwd", 403))
    lines.append(web(t + timedelta(seconds=9), "192.0.2.150", "GET",
                     "/download?file=..%2F..%2F..%2F..%2Fetc%2Fshadow", 403))
    lines.append(web(t + timedelta(seconds=30), "192.0.2.150", "GET",
                     "/search?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E", 200))
    lines.append(web(t + timedelta(seconds=44), "192.0.2.150", "GET",
                     "/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", 200))

    lines.sort(key=lambda x: x[0])
    return [line for _, line in lines]


# --------------------------------------------------------------------------- #
# Windows Security events (same columns as export-windows-events.ps1)
# --------------------------------------------------------------------------- #

def windows_rows() -> list[dict]:
    rows = []
    comp = "win-victim.lab.local"

    def add(ts, eid, user="", ip="", logon="", group="", actor=""):
        rows.append({"TimeCreated": ts.strftime("%Y-%m-%dT%H:%M:%S.0000000-06:00"),
                     "EventID": eid, "Computer": comp, "User": user, "SourceIP": ip,
                     "LogonType": logon, "Group": group, "Actor": actor})

    for day in range(2):
        add(DAY1 + timedelta(days=day, hours=8, minutes=31), 4624, "alice", "-", 2)
        add(DAY1 + timedelta(days=day, hours=9, minutes=2), 4624, "carol", "10.0.50.31", 3)
        add(DAY1 + timedelta(days=day, hours=12, minutes=0), 4624, "WIN-VICTIM$", "-", 5)
        add(DAY1 + timedelta(days=day, hours=8, minutes=30), 4625, "alice", "-", 2)

    # Attack 7: SMB brute force from the Kali VM, success, backdoor admin, log wipe.
    t = DAY1 + timedelta(days=1, hours=19, minutes=45)
    for i in range(30):
        add(t + timedelta(seconds=i * 1.5), 4625, "Administrator", "10.0.50.50", 3)
    t += timedelta(seconds=50)
    add(t, 4624, "Administrator", "10.0.50.50", 3)
    add(t + timedelta(minutes=1), 4720, "svc-update", actor="Administrator")
    add(t + timedelta(minutes=1, seconds=5), 4732, "svc-update", group="Administrators",
        actor="Administrator")
    add(t + timedelta(minutes=4), 1102, actor="Administrator")

    rows.sort(key=lambda r: r["TimeCreated"])
    return rows


def main() -> None:
    (OUT / "auth.log").write_text("\n".join(auth_log()) + "\n", encoding="utf-8")
    (OUT / "access.log").write_text("\n".join(access_log()) + "\n", encoding="utf-8")
    with (OUT / "windows_security.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["TimeCreated", "EventID", "Computer", "User",
                                                "SourceIP", "LogonType", "Group", "Actor"])
        writer.writeheader()
        writer.writerows(windows_rows())
    print(f"Sample logs written to {OUT}")


if __name__ == "__main__":
    main()
