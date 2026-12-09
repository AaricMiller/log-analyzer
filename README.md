# 🛡️ Log Analyzer

![Tests](https://github.com/YOUR-USERNAME/log-analyzer/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A command-line tool that finds attacks in Linux SSH auth logs and web server access logs. It's a small version of the detection rules that run in a SOC's SIEM. It flags brute-force attacks, compromised accounts, password spraying, web exploits and scanners, maps every alert to **MITRE ATT&CK**, and produces terminal, JSON or HTML reports.

![HTML report](docs/report-screenshot.png)

*The HTML report for the included sample logs. Open [`docs/sample-report.html`](docs/sample-report.html) to explore it.*

## Quick start

```bash
git clone https://github.com/YOUR-USERNAME/log-analyzer.git
cd log-analyzer
python -m log_analyzer samples/auth.log samples/access.log --year 2026
```

No dependencies: it uses only the Python standard library. To install the `logscan` command, run `pip install .`

## What it detects

| Rule | Severity | Looks for | MITRE ATT&CK |
|---|---|---|---|
| Successful login after failures | 🔴 Critical | A login succeeding from an IP that just failed many times: a likely break-in | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| SSH brute force | 🟠 High | ≥5 failed logins from one IP within 10 minutes | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| Web application attacks | 🟠 High | SQL injection, XSS, path traversal, command injection, Log4Shell, including URL-encoded and double-encoded payloads | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application |
| Password spraying | 🟡 Medium | One IP trying ≥5 different usernames | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| Direct root login | 🟡 Medium | `root` logging in over SSH | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts |
| Known attack tools | 🟡 Medium | User agents like sqlmap, Nikto, gobuster, Nuclei | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Vulnerability Scanning |
| Directory brute-forcing | 🟡 Medium | ≥20 "404 Not Found" responses to one IP within a minute | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Wordlist Scanning |
| Sensitive file probing | 🟡 Medium | Requests for `.env`, `.git/`, backups, `wp-config.php` | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Wordlist Scanning |
| Off-hours login | 🔵 Low | Successful logins between 00:00 and 05:00 | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| Request flood | 🔵 Low | ≥300 requests from one IP within a minute | [T1499](https://attack.mitre.org/techniques/T1499/) Endpoint Denial of Service |

Every alert includes the **evidence**: the exact log lines, with file names and line numbers, so you can verify it yourself.

## Usage

```bash
logscan /var/log/auth.log /var/log/nginx/access.log          # colored terminal report
logscan /var/log/auth.log* -f html -o report.html             # rotated .gz logs work too
logscan access.log -f json | jq '.alerts[] | select(.severity=="high")'
logscan auth.log --ignore 10.0.0.0/8 --ignore 192.168.1.5     # skip trusted networks
logscan auth.log --brute-force 10 --window 5                  # tune the thresholds
logscan auth.log --fail-on high                               # exit 1 if anything high or critical
```

`--fail-on` makes it easy to run from cron or CI and alert only when something serious turns up. Run `logscan --help` for every option.

**Supported formats** (detected automatically, line by line):
- Linux auth logs (`/var/log/auth.log`, `/var/log/secure`) with classic syslog or ISO 8601 timestamps
- Apache and Nginx access logs in the `combined` or `common` format
- Gzipped rotated logs (`auth.log.2.gz`) and stdin (`-`)

## Sample data

`samples/` contains a day of realistic logs (3,300 lines) with attacks hidden inside normal traffic. [`samples/generate_samples.py`](samples/generate_samples.py) explains what's hidden and recreates the files. All attacker IPs come from the ranges reserved for documentation (RFC 5737), so they belong to no one.

Try finding the attacker who actually **got in**, and the web attack that **returned 200 OK**.

## How it works

```
log files ──► parsers.py ──► LogEvent objects ──► detectors.py ──► Alerts ──► report.py
             (regex per format)   (time, IP, user,      (one function     (text / JSON / HTML)
                                   path, status...)       per rule)
```

A few of the ideas involved:

- **Sliding time windows.** "5 failures" means nothing without "within 10 minutes". A user who mistypes their password 5 times in a month is not an attack. A two-pointer sliding window finds the busiest stretch for each IP in O(n) time.
- **Decoding before matching.** Attackers URL-encode payloads to slip past simple filters, sometimes twice: `..%252f` → `..%2f` → `../`. Requests are decoded twice before the signatures are checked.
- **Correlation beats single events.** A failed login is noise. A successful login is normal. A successful login from an IP that just failed 14 times is the most important alert in the report.
- **Logs are hostile input.** Attackers control what ends up in access logs, so the HTML report escapes every value from them. Otherwise, opening the report would run the attacker's XSS payload in *your* browser. There's a test for this.
- **Avoiding false positives.** Signatures are tuned so that ordinary traffic like `?q=O'Brien` or `/union-station-review` doesn't trigger alerts, and there are tests for those too.

## Running the tests

```bash
python -m unittest -v
```

The 48 tests cover parsing, each detection rule (including cases that *shouldn't* alert), report rendering, HTML escaping, the CLI, and an end-to-end check that every attack in the sample logs is found. GitHub Actions runs them on Python 3.9–3.13 on every push.

## Limitations and ideas for improvement

- Signature matching catches common payloads, not every obfuscation. Real WAFs like ModSecurity use hundreds of rules.
- Classic syslog timestamps don't include a year or time zone. Use `--year` for old logs.
- It analyses files after the fact. A next step would be watching logs live (`tail -f`) and sending alerts to Slack or email.
- Ideas: GeoIP lookups for "impossible travel", a Windows Event Log parser, exporting alerts in Sigma rule format.

## What I learned

- What SSH and web attacks look like in real logs, and how defenders detect them
- The MITRE ATT&CK framework and how SOC teams use it to classify alerts
- Parsing messy real-world formats with regular expressions
- Thinking about false positives as seriously as detections
- Treating log data as untrusted input
- Testing detection logic, and setting up CI with GitHub Actions

## License

[MIT](LICENSE)
