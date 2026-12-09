"""Command-line interface: ``logscan auth.log access.log``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyzer import analyze_files
from .detectors import Thresholds
from .models import SEVERITIES
from .report import render_html, render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logscan",
        description="Find attacks in SSH auth logs and web server access logs.",
        epilog="Example: logscan /var/log/auth.log /var/log/nginx/access.log -f html -o report.html",
    )
    p.add_argument("files", nargs="+", help="log files to analyse (.gz is fine; '-' reads stdin)")
    p.add_argument("-f", "--format", choices=["text", "json", "html"], default="text",
                   help="output format (default: text)")
    p.add_argument("-o", "--output", help="write the report to this file instead of the screen")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="only show alerts at this severity or above")
    p.add_argument("--fail-on", choices=SEVERITIES,
                   help="exit with status 1 if any alert is at this severity or above "
                        "(useful in cron jobs and CI)")
    p.add_argument("--ignore", action="append", default=[], metavar="IP_OR_CIDR",
                   help="ignore traffic from an IP or network, e.g. 10.0.0.0/8 (repeatable)")
    p.add_argument("--year", type=int,
                   help="year for syslog timestamps, which don't include one (default: this year)")
    p.add_argument("--no-color", action="store_true", help="disable colored output")

    t = p.add_argument_group("detection thresholds")
    d = Thresholds()
    t.add_argument("--brute-force", type=int, default=d.brute_force_attempts, metavar="N",
                   help=f"failed logins from one IP to count as brute force (default: {d.brute_force_attempts})")
    t.add_argument("--window", type=int, default=d.brute_force_window // 60, metavar="MIN",
                   help=f"brute-force time window in minutes (default: {d.brute_force_window // 60})")
    t.add_argument("--spray", type=int, default=d.spray_usernames, metavar="N",
                   help=f"distinct usernames from one IP to count as spraying (default: {d.spray_usernames})")
    t.add_argument("--scan-404s", type=int, default=d.scan_404s, metavar="N",
                   help=f"404s per minute from one IP to count as scanning (default: {d.scan_404s})")
    t.add_argument("--flood", type=int, default=d.flood_requests, metavar="N",
                   help=f"requests per minute from one IP to count as a flood (default: {d.flood_requests})")
    t.add_argument("--off-hours", default=f"{d.off_hours_start}-{d.off_hours_end}", metavar="START-END",
                   help="hours (24h, server time) when logins are unusual (default: 0-5)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        start, end = (int(x) for x in args.off_hours.split("-"))
        assert 0 <= start <= 23 and 0 <= end <= 24
    except (ValueError, AssertionError):
        print("error: --off-hours must look like 0-5 or 22-6", file=sys.stderr)
        return 2

    thresholds = Thresholds(
        brute_force_attempts=args.brute_force, brute_force_window=args.window * 60,
        spray_usernames=args.spray, scan_404s=args.scan_404s, flood_requests=args.flood,
        off_hours_start=start, off_hours_end=end,
    )

    for path in args.files:
        if path != "-" and not Path(path).is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 2
    try:
        report = analyze_files(args.files, thresholds, year=args.year, ignore=args.ignore)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    all_alerts = report.alerts
    cutoff = SEVERITIES.index(args.min_severity)
    report.alerts = [a for a in all_alerts if a.severity_rank <= cutoff]

    if args.format == "json":
        output = render_json(report)
    elif args.format == "html":
        output = render_html(report)
    else:
        use_color = not args.no_color and not args.output and sys.stdout.isatty()
        output = render_text(report, color=use_color)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"Report written to {args.output} ({len(report.alerts)} alerts)", file=sys.stderr)
    else:
        print(output)

    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on)
        if any(a.severity_rank <= limit for a in all_alerts):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
