"""Command-line interface.

Examples
--------
    python -m logsentinel samples/auth.log
    python -m logsentinel samples/*.log samples/windows_security.csv --html report.html
    python -m logsentinel /var/log/auth.log --json alerts.json --fail-on high
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .detectors import run_detections
from .models import SEVERITY_ORDER
from .parsers import load_events
from .report import meets_severity, print_console, write_html, write_json


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logsentinel",
        description="Analyze security logs and detect attacks mapped to MITRE ATT&CK.",
    )
    p.add_argument("files", nargs="+", type=Path, help="log files to analyze")
    p.add_argument("-f", "--format", choices=["auto", "auth", "web", "windows"],
                   default="auto", help="log format (default: detect automatically)")
    p.add_argument("--year", type=int,
                   help="year for syslog lines that have none (default: current year)")
    p.add_argument("-c", "--config", type=Path, help="JSON file that overrides thresholds")
    p.add_argument("--html", type=Path, help="write an HTML report to this path")
    p.add_argument("--json", type=Path, help="write alerts as JSON to this path")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="low",
                   help="hide alerts below this severity")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                   help="exit with code 2 if any alert is at or above this severity")
    p.add_argument("-q", "--quiet", action="store_true", help="no console output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    config = None
    if args.config:
        try:
            config = json.loads(args.config.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read config {args.config}: {exc}", file=sys.stderr)
            return 1

    events, files = [], []
    for path in args.files:
        if not path.is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 1
        try:
            fmt, file_events = load_events(path, args.format, args.year)
        except (OSError, ValueError) as exc:
            print(f"error: cannot parse {path}: {exc}", file=sys.stderr)
            return 1
        events.extend(file_events)
        files.append({"path": str(path), "format": fmt, "events": len(file_events)})

    alerts = run_detections(events, config)
    floor = SEVERITY_ORDER[args.min_severity]
    alerts = [a for a in alerts if a.severity_rank >= floor]

    times = sorted(e.timestamp for e in events)
    stats = {
        "files": files,
        "total_events": len(events),
        "first_event": times[0].strftime("%Y-%m-%d %H:%M") if times else None,
        "last_event": times[-1].strftime("%Y-%m-%d %H:%M") if times else None,
    }

    if not args.quiet:
        print_console(alerts, stats)
    if args.json:
        write_json(alerts, stats, args.json)
        if not args.quiet:
            print(f"JSON written to {args.json}")
    if args.html:
        write_html(alerts, events, stats, args.html)
        if not args.quiet:
            print(f"HTML report written to {args.html}")

    if args.fail_on and meets_severity(alerts, args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
