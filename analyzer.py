"""Ties parsing and detection together into a single Report."""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from .detectors import Thresholds, run_rules
from .models import Alert, LogEvent, ParseStats
from .parsers import LogParser


@dataclass
class Report:
    files: list[str]
    stats: ParseStats
    alerts: list[Alert]
    start: datetime | None = None
    end: datetime | None = None
    event_counts: dict[str, int] = field(default_factory=dict)
    status_classes: dict[str, int] = field(default_factory=dict)
    top_failed_login_ips: list[tuple[str, int]] = field(default_factory=list)
    top_web_ips: list[tuple[str, int]] = field(default_factory=list)
    unique_ips: int = 0
    ignored_ips: int = 0


def _ignore_filter(networks: list[str]):
    parsed = [ipaddress.ip_network(n, strict=False) for n in networks]

    def ignored(ip: str | None) -> bool:
        if not ip or not parsed:
            return False
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in net for net in parsed)

    return ignored


def build_report(files: list[str], events: list[LogEvent], stats: ParseStats,
                 thresholds: Thresholds | None = None,
                 ignore: list[str] | None = None) -> Report:
    is_ignored = _ignore_filter(ignore or [])
    kept = [e for e in events if not is_ignored(e.ip)]
    alerts = run_rules(kept, thresholds)

    web = [e for e in kept if e.kind == "http"]
    timestamps = [e.timestamp for e in kept]
    return Report(
        files=files,
        stats=stats,
        alerts=alerts,
        start=min(timestamps, default=None),
        end=max(timestamps, default=None),
        event_counts=dict(Counter(e.kind for e in kept)),
        status_classes=dict(sorted(Counter(f"{e.status // 100}xx" for e in web if e.status).items())),
        top_failed_login_ips=Counter(e.ip for e in kept if e.kind == "failed_login").most_common(5),
        top_web_ips=Counter(e.ip for e in web).most_common(5),
        unique_ips=len({e.ip for e in kept if e.ip}),
        ignored_ips=len({e.ip for e in events if is_ignored(e.ip)}),
    )


def analyze_files(files: list[str], thresholds: Thresholds | None = None,
                  year: int | None = None, ignore: list[str] | None = None) -> Report:
    """Parse one or more log files and run every detection rule over them."""
    parser = LogParser(year=year)
    events: list[LogEvent] = []
    for path in files:
        events.extend(parser.parse_file(path))
    return build_report(files, events, parser.stats, thresholds, ignore)
