"""Detection rules. Each rule takes parsed events and returns a list of Alerts.

Every alert is mapped to a MITRE ATT&CK technique (https://attack.mitre.org),
the common language security teams use to describe attacker behaviour.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Callable, Iterable
from urllib.parse import unquote_plus

from .models import Alert, LogEvent


@dataclass
class Thresholds:
    """Tunable numbers. Lower them to be more sensitive, raise them to cut noise."""

    brute_force_attempts: int = 5  # failed logins from one IP...
    brute_force_window: int = 600  # ...within this many seconds
    spray_usernames: int = 5  # distinct usernames tried from one IP
    scan_404s: int = 20  # "not found" responses to one IP...
    scan_window: int = 60  # ...within this many seconds
    flood_requests: int = 300  # requests from one IP...
    flood_window: int = 60  # ...within this many seconds
    off_hours_start: int = 0  # successful logins between these hours
    off_hours_end: int = 5  # (server local time) are flagged


# --- Helpers -----------------------------------------------------------------------

def _by_ip(events: Iterable[LogEvent]) -> dict[str, list[LogEvent]]:
    groups: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        groups[event.ip or "unknown"].append(event)
    for group in groups.values():
        group.sort(key=lambda e: e.timestamp)
    return groups


def _peak_in_window(events: list[LogEvent], seconds: int) -> tuple[int, int, int]:
    """Most events inside any sliding time window: (count, first_index, last_index).

    Uses the "two pointers" technique, so it's O(n) on time-sorted events.
    """
    best = (0, 0, 0)
    left = 0
    for right, event in enumerate(events):
        while (event.timestamp - events[left].timestamp).total_seconds() > seconds:
            left += 1
        if right - left + 1 > best[0]:
            best = (right - left + 1, left, right)
    return best


def _evidence(events: Iterable[LogEvent], limit: int = 5) -> list[str]:
    lines = []
    for event in list(events)[:limit]:
        raw = event.raw if len(event.raw) <= 300 else event.raw[:297] + "..."
        lines.append(f"{event.source_file}:{event.line_no}: {raw}")
    return lines


def _summarise(counter: Counter, limit: int = 6) -> str:
    items = [f"{name or '(empty)'} ({n})" for name, n in counter.most_common(limit)]
    extra = len(counter) - limit
    return ", ".join(items) + (f" and {extra} more" if extra > 0 else "")


def _duration(seconds: int) -> str:
    return f"{seconds // 60} minutes" if seconds >= 120 else f"{seconds} seconds"


# --- SSH rules ------------------------------------------------------------------------

def detect_brute_force(events: list[LogEvent], t: Thresholds) -> list[Alert]:
    """Many failed logins from one IP in a short time."""
    alerts = []
    failures = (e for e in events if e.kind == "failed_login")
    for ip, evs in _by_ip(failures).items():
        peak, lo, hi = _peak_in_window(evs, t.brute_force_window)
        if peak < t.brute_force_attempts:
            continue
        users = Counter(e.user for e in evs)
        alerts.append(Alert(
            rule="ssh_brute_force", severity="high", title="SSH brute-force attack",
            description=(f"{len(evs)} failed SSH logins from {ip}, peaking at {peak} within "
                         f"{_duration(t.brute_force_window)}. Accounts targeted: {_summarise(users)}."),
            ip=ip, first_seen=evs[0].timestamp, last_seen=evs[-1].timestamp, count=len(evs),
            mitre="T1110.001 Brute Force: Password Guessing", evidence=_evidence(evs[lo:hi + 1]),
        ))
    return alerts


def detect_password_spraying(events: list[LogEvent], t: Thresholds) -> list[Alert]:
    """One IP trying lots of different usernames - guessing which accounts exist."""
    alerts = []
    attempts = (e for e in events if e.kind in ("failed_login", "invalid_user"))
    for ip, evs in _by_ip(attempts).items():
        # sshd often logs "Invalid user X" *and* "Failed password for invalid user X" for
        # the same attempt, so count failures, and only fall back to "Invalid user" lines
        # for usernames that never reached a password prompt.
        users = Counter(e.user for e in evs if e.kind == "failed_login")
        for e in evs:
            if e.kind == "invalid_user" and e.user not in users:
                users[e.user] += 1
        if len(users) < t.spray_usernames:
            continue
        invalid = {e.user for e in evs if e.invalid_user}
        alerts.append(Alert(
            rule="ssh_password_spraying", severity="medium",
            title="Password spraying / username enumeration",
            description=(f"{ip} tried {len(users)} different usernames ({len(invalid)} of which don't "
                         f"exist on this server): {_summarise(users, 10)}."),
            ip=ip, first_seen=evs[0].timestamp, last_seen=evs[-1].timestamp,
            count=sum(users.values()), mitre="T1110.003 Brute Force: Password Spraying", evidence=_evidence(evs),
        ))
    return alerts


def detect_success_after_failures(events: list[LogEvent], t: Thresholds) -> list[Alert]:
    """A login that succeeds after many failures from the same IP: a likely break-in."""
    alerts = []
    failures: dict[str, list[LogEvent]] = defaultdict(list)
    reported: set[tuple[str | None, str | None]] = set()
    ssh = sorted((e for e in events if e.kind in ("failed_login", "accepted_login")),
                 key=lambda e: e.timestamp)
    for event in ssh:
        if event.kind == "failed_login":
            failures[event.ip or "unknown"].append(event)
            continue
        prior = failures[event.ip or "unknown"]
        if len(prior) < t.brute_force_attempts or (event.ip, event.user) in reported:
            continue
        reported.add((event.ip, event.user))
        alerts.append(Alert(
            rule="ssh_success_after_failures", severity="critical",
            title="Successful login after repeated failures",
            description=(f"'{event.user}' logged in from {event.ip} via {event.auth_method} after "
                         f"{len(prior)} failed attempts from the same address. Treat the account as "
                         "compromised until proven otherwise: review what the session did, reset "
                         "the password and check ~/.ssh/authorized_keys for added keys."),
            ip=event.ip, first_seen=prior[0].timestamp, last_seen=event.timestamp,
            count=len(prior) + 1, mitre="T1078 Valid Accounts",
            evidence=_evidence(prior[-3:] + [event]),
        ))
    return alerts


def detect_root_login(events: list[LogEvent], t: Thresholds) -> list[Alert]:
    """Direct root logins over SSH. Best practice is to disable them entirely."""
    alerts = []
    logins = (e for e in events if e.kind == "accepted_login" and e.user == "root")
    for ip, evs in _by_ip(logins).items():
        alerts.append(Alert(
            rule="ssh_root_login", severity="medium", title="Direct root login over SSH",
            description=(f"root logged in directly from {ip} ({len(evs)} time{'s' if len(evs) != 1 else ''}). Direct root logins "
                         "leave no record of who used the account. Set 'PermitRootLogin no' in "
                         "sshd_config and use sudo instead."),
            ip=ip, first_seen=evs[0].timestamp, last_seen=evs[-1].timestamp, count=len(evs),
            mitre="T1078.003 Valid Accounts: Local Accounts", evidence=_evidence(evs),
        ))
    return alerts


def detect_off_hours_logins(events: list[LogEvent], t: Thresholds) -> list[Alert]:
    """Successful logins in the middle of the night, when nobody should be working."""
    start, end = t.off_hours_start, t.off_hours_end

    def off_hours(hour: int) -> bool:
        return start <= hour < end if start < end else hour >= start or hour < end

    groups: dict[tuple, list[LogEvent]] = defaultdict(list)
    for e in events:
        if e.kind == "accepted_login" and off_hours(e.timestamp.hour):
            groups[(e.user, e.ip)].append(e)
    return [
        Alert(
            rule="ssh_off_hours_login", severity="low", title="Login outside normal hours",
            description=(f"'{user}' logged in from {ip} at "
                         f"{', '.join(e.timestamp.strftime('%H:%M') for e in evs[:5])} "
                         f"(off-hours window is {start:02d}:00-{end:02d}:00). Check this was expected."),
            ip=ip, first_seen=evs[0].timestamp, last_seen=evs[-1].timestamp, count=len(evs),
            mitre="T1078 Valid Accounts", evidence=_evidence(evs),
        )
        for (user, ip), evs in groups.items()
    ]


# --- Web rules ----------------------------------------------------------------------

# Matched against the URL after URL-decoding it (twice, to catch double encoding).
WEB_SIGNATURES = {
    "SQL injection": re.compile(
        r"union\s+(all\s+)?select|'\s*or\s+'?\w+'?\s*=\s*'?\w+|\bor\s+1\s*=\s*1|sleep\s*\(\s*\d+\s*\)"
        r"|benchmark\s*\(|information_schema|;\s*drop\s+table|'\s*(--|#)", re.I),
    "Cross-site scripting (XSS)": re.compile(
        r"<\s*script|javascript\s*:|\bon(error|load|mouseover|focus)\s*=|<\s*(svg|img|iframe)\b[^>]*on\w+",
        re.I),
    "Path traversal": re.compile(
        r"\.\./|\.\.\\|/etc/(passwd|shadow|hosts)|c:\\windows|boot\.ini", re.I),
    "Command injection": re.compile(
        r"[;|`&]\s*(cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|ping)\b|\$\(\s*\w+|/bin/(ba)?sh", re.I),
    "Log4Shell (CVE-2021-44228)": re.compile(r"\$\{\s*jndi\s*:", re.I),
    "Sensitive file probe": re.compile(
        r"/\.env\b|/\.git/|/\.aws/|/\.ssh/|wp-config\.php|/phpinfo\.php|/server-status"
        r"|\.(bak|old|sql|swp)(\?|$)", re.I),
}

SCANNER_AGENTS = re.compile(
    r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|dirb/|feroxbuster|ffuf|wfuzz|wpscan|"
    r"nuclei|zgrab|acunetix|nessus|openvas|hydra|jaeles|whatweb", re.I)


def _decode(text: str) -> str:
    for _ in range(2):
        text = unquote_plus(text)
    return text


def detect_web_attacks(events: list[LogEvent], t: Thresholds) -> list[Alert]:
    """Requests containing exploit payloads: SQLi, XSS, traversal, Log4Shell..."""
    alerts = []
    hits_by_ip: dict[str, list[tuple[LogEvent, list[str]]]] = defaultdict(list)
    for e in events:
        if e.kind != "http":
            continue
        targets = [_decode(e.path or ""), e.user_agent or ""]
        matched = [name for name, rx in WEB_SIGNATURES.items() if any(rx.search(x) for x in targets)]
        if matched:
            hits_by_ip[e.ip or "unknown"].append((e, matched))

    for ip, hits in hits_by_ip.items():
        hits.sort(key=lambda h: h[0].timestamp)
        kinds = Counter(name for _, names in hits for name in names)
        successes = [e for e, _ in hits if e.status and 200 <= e.status < 300]
        description = (f"{len(hits)} request(s) from {ip} contained attack payloads: "
                       f"{_summarise(kinds)}.")
        if successes:
            description += (f" {len(successes)} got a 2xx (success) response - check whether "
                            f"they worked, starting with {successes[0].path}")
        # Show successful attempts first: they matter most.
        ordered = successes + [e for e, _ in hits if e not in successes]
        # Probing for files like .env is reconnaissance; actual payloads are more serious.
        recon_only = set(kinds) == {"Sensitive file probe"}
        alerts.append(Alert(
            rule="web_sensitive_files" if recon_only else "web_attack",
            severity="medium" if recon_only else "high",
            title="Probing for sensitive files" if recon_only else "Web application attack attempts",
            description=description, ip=ip, first_seen=hits[0][0].timestamp,
            last_seen=hits[-1][0].timestamp, count=len(hits),
            mitre=("T1595.003 Active Scanning: Wordlist Scanning" if recon_only
                   else "T1190 Exploit Public-Facing Application"),
            evidence=_evidence(ordered),
        ))
    return alerts


def detect_scanners(events: list[LogEvent], t: Thresholds) -> list[Alert]:
    """Automated scanning: known tool user agents, or a burst of 404s."""
    alerts = []
    web = _by_ip(e for e in events if e.kind == "http")
    for ip, evs in web.items():
        tools = Counter(m.group(0).lower() for e in evs
                        if e.user_agent and (m := SCANNER_AGENTS.search(e.user_agent)))
        not_found = [e for e in evs if e.status == 404]
        peak, lo, hi = _peak_in_window(not_found, t.scan_window) if not_found else (0, 0, 0)

        if tools:
            tool_evs = [e for e in evs if e.user_agent and SCANNER_AGENTS.search(e.user_agent)]
            alerts.append(Alert(
                rule="web_scanner_tool", severity="medium", title="Known attack tool detected",
                description=(f"{ip} identified itself as {_summarise(tools)} in its User-Agent "
                             f"({len(tool_evs)} requests)."),
                ip=ip, first_seen=tool_evs[0].timestamp, last_seen=tool_evs[-1].timestamp,
                count=len(tool_evs), mitre="T1595.002 Active Scanning: Vulnerability Scanning",
                evidence=_evidence(tool_evs),
            ))
        if peak >= t.scan_404s:
            alerts.append(Alert(
                rule="web_content_discovery", severity="medium",
                title="Directory / file brute-forcing",
                description=(f"{ip} triggered {len(not_found)} 'not found' (404) responses, peaking at "
                             f"{peak} within {_duration(t.scan_window)} - typical of tools guessing "
                             "hidden pages from a wordlist."),
                ip=ip, first_seen=not_found[0].timestamp, last_seen=not_found[-1].timestamp,
                count=len(not_found), mitre="T1595.003 Active Scanning: Wordlist Scanning",
                evidence=_evidence(not_found[lo:hi + 1]),
            ))
    return alerts


def detect_request_flood(events: list[LogEvent], t: Thresholds) -> list[Alert]:
    """A single IP sending an unusually high number of requests."""
    alerts = []
    for ip, evs in _by_ip(e for e in events if e.kind == "http").items():
        peak, lo, hi = _peak_in_window(evs, t.flood_window)
        if peak < t.flood_requests:
            continue
        alerts.append(Alert(
            rule="web_request_flood", severity="low", title="High request rate",
            description=(f"{ip} sent {peak} requests within {_duration(t.flood_window)} "
                         f"({len(evs)} in total). Could be a denial-of-service attempt, a scraper "
                         "or a misbehaving client. Consider rate limiting."),
            ip=ip, first_seen=evs[lo].timestamp, last_seen=evs[hi].timestamp, count=peak,
            mitre="T1499 Endpoint Denial of Service", evidence=_evidence(evs[lo:hi + 1], 3),
        ))
    return alerts


ALL_RULES: list[Callable[[list[LogEvent], Thresholds], list[Alert]]] = [
    detect_success_after_failures,
    detect_brute_force,
    detect_password_spraying,
    detect_root_login,
    detect_off_hours_logins,
    detect_web_attacks,
    detect_scanners,
    detect_request_flood,
]


def run_rules(events: list[LogEvent], thresholds: Thresholds | None = None) -> list[Alert]:
    thresholds = thresholds or Thresholds()
    alerts = [alert for rule in ALL_RULES for alert in rule(events, thresholds)]
    return sorted(alerts, key=lambda a: (a.severity_rank, a.first_seen))
