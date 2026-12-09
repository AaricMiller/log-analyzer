"""Turn raw log lines into structured LogEvents.

Supported formats (detected automatically, line by line):

* Linux auth logs (``/var/log/auth.log``, ``/var/log/secure``) with either
  classic syslog timestamps (``Mar 14 03:12:45``) or ISO 8601 timestamps
  (``2026-03-14T03:12:45.123456+00:00``), as written by sshd.
* Web server access logs in the Apache/Nginx "combined" or "common" format.

Files ending in ``.gz`` (rotated logs) are read transparently.
"""

from __future__ import annotations

import gzip
import re
import sys
from datetime import datetime
from typing import Iterable, Iterator

from .models import LogEvent, ParseStats

MONTHS = {name: i for i, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

IP = r"(?P<ip>[0-9a-fA-F:.]+)"

# --- Auth log -------------------------------------------------------------------
SYSLOG_LINE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[\d+\])?:\s?(?P<msg>.*)$"
)
ISO_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[\d+\])?:\s?(?P<msg>.*)$"
)
SSH_FAILED = re.compile(
    r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S*) from " + IP
)
SSH_ACCEPTED = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from " + IP)
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from " + IP)
# sshd/syslog collapse duplicates: "message repeated 5 times: [ Failed password ... ]"
REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[\s*(?P<msg>.*?)\s*\]$")

# --- Access log -----------------------------------------------------------------
ACCESS_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<request>[^"]*)" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)
ACCESS_TIME = re.compile(
    r"(?P<day>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):(?P<time>\d{2}:\d{2}:\d{2})"
)


class LogParser:
    """Parses log lines into events and keeps count of what it saw.

    Classic syslog timestamps have no year, so ``year`` supplies it. If the
    month goes backwards (Dec -> Jan) partway through a file, the year rolls over.
    Timestamps are kept in the server's local time, as they appear in the log.
    """

    def __init__(self, year: int | None = None) -> None:
        self.year = year or datetime.now().year
        self.stats = ParseStats()
        self._file_year = self.year
        self._last_month: int | None = None

    # -- Public API ----------------------------------------------------------------
    def parse_file(self, path: str) -> list[LogEvent]:
        return self.parse_lines(_read_lines(path), source_file=path)

    def parse_lines(self, lines: Iterable[str], source_file: str = "") -> list[LogEvent]:
        self._file_year, self._last_month = self.year, None
        events: list[LogEvent] = []
        for line_no, line in enumerate(lines, 1):
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            self.stats.total_lines += 1
            parsed = self.parse_line(line)
            if parsed is None:
                self.stats.unrecognised += 1
            elif not parsed:
                self.stats.ignored += 1
            else:
                self.stats.parsed += 1
                for event in parsed:
                    event.source_file, event.line_no, event.raw = source_file, line_no, line
                events.extend(parsed)
        return events

    def parse_line(self, line: str) -> list[LogEvent] | None:
        """Return events for a line: [] if irrelevant, None if unrecognised."""
        m = ACCESS_LINE.match(line)
        if m:
            return self._access_event(m)
        m = SYSLOG_LINE.match(line)
        if m:
            ts = self._syslog_time(m["mon"], m["day"], m["time"])
            return self._auth_events(m["proc"], m["msg"], ts) if ts else None
        m = ISO_LINE.match(line)
        if m:
            ts = _iso_time(m["ts"])
            return self._auth_events(m["proc"], m["msg"], ts) if ts else None
        return None

    # -- Auth logs -----------------------------------------------------------------
    def _syslog_time(self, mon: str, day: str, time: str) -> datetime | None:
        month = MONTHS.get(mon)
        if month is None:
            return None
        if self._last_month is not None and month < self._last_month - 6:
            self._file_year += 1  # crossed New Year
        self._last_month = month
        try:
            return datetime.strptime(f"{self._file_year}-{month}-{day} {time}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None

    @staticmethod
    def _auth_events(proc: str, msg: str, ts: datetime) -> list[LogEvent]:
        if not proc.startswith("sshd"):
            return []  # cron, sudo, systemd... recognised but not analysed
        repeats = 1
        m = REPEATED.match(msg)
        if m:
            repeats, msg = int(m["n"]), m["msg"]

        if m := SSH_FAILED.search(msg):
            event = LogEvent(ts, "failed_login", ip=m["ip"], user=m["user"],
                             invalid_user=bool(m["invalid"]), auth_method=m["method"])
        elif m := SSH_ACCEPTED.search(msg):
            event = LogEvent(ts, "accepted_login", ip=m["ip"], user=m["user"],
                             auth_method=m["method"])
        elif m := SSH_INVALID.search(msg):
            event = LogEvent(ts, "invalid_user", ip=m["ip"], user=m["user"], invalid_user=True)
        else:
            return []
        return [event] + [LogEvent(**vars(event)) for _ in range(repeats - 1)]

    # -- Access logs ---------------------------------------------------------------
    @staticmethod
    def _access_event(m: re.Match) -> list[LogEvent] | None:
        t = ACCESS_TIME.match(m["ts"])
        if not t or t["mon"] not in MONTHS:
            return None
        ts = datetime.strptime(
            f"{t['year']}-{MONTHS[t['mon']]}-{t['day']} {t['time']}", "%Y-%m-%d %H:%M:%S")
        parts = m["request"].split()
        if len(parts) == 3:
            method, path = parts[0], parts[1]
        else:  # malformed request, e.g. raw bytes from a port scanner
            method, path = None, m["request"]
        return [LogEvent(ts, "http", ip=m["ip"], method=method, path=path,
                         status=int(m["status"]), user_agent=m["ua"] or None)]


def _iso_time(text: str) -> datetime | None:
    try:
        # Python < 3.11 can't parse a trailing "Z", so normalise it.
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=None)


def _read_lines(path: str) -> Iterator[str]:
    if path == "-":
        yield from sys.stdin
        return
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        yield from handle
