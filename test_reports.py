import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from log_analyzer.analyzer import analyze_files, build_report
from log_analyzer.cli import main
from log_analyzer.models import ParseStats
from log_analyzer.parsers import LogParser
from log_analyzer.report import render_html, render_json, render_text

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")
AUTH = os.path.join(SAMPLES, "auth.log")
ACCESS = os.path.join(SAMPLES, "access.log")


class TestSampleLogs(unittest.TestCase):
    """End-to-end: every attack hidden in the sample logs must be found."""

    @classmethod
    def setUpClass(cls):
        cls.report = analyze_files([AUTH, ACCESS], year=2026)

    def find(self, rule, ip):
        return [a for a in self.report.alerts if a.rule == rule and a.ip == ip]

    def test_expected_alerts(self):
        expected = [
            ("ssh_success_after_failures", "192.0.2.77"),
            ("ssh_brute_force", "203.0.113.45"),
            ("ssh_password_spraying", "198.51.100.23"),
            ("ssh_root_login", "10.0.0.5"),
            ("ssh_off_hours_login", "192.0.2.77"),
            ("web_attack", "198.51.100.150"),
            ("web_attack", "192.0.2.200"),
            ("web_scanner_tool", "203.0.113.99"),
            ("web_content_discovery", "203.0.113.99"),
            ("web_request_flood", "192.0.2.50"),
        ]
        for rule, ip in expected:
            self.assertTrue(self.find(rule, ip), f"missing {rule} for {ip}")

    def test_no_alerts_for_legitimate_staff(self):
        staff = {"192.168.1.21", "192.168.1.34", "192.168.1.52"}
        self.assertFalse([a for a in self.report.alerts if a.ip in staff])

    def test_ignore_network(self):
        report = analyze_files([AUTH, ACCESS], year=2026, ignore=["192.0.2.0/24"])
        self.assertFalse([a for a in report.alerts if a.ip and a.ip.startswith("192.0.2.")])
        self.assertGreater(report.ignored_ips, 0)

    def test_text_and_json_render(self):
        text = render_text(self.report, color=False)
        self.assertIn("CRITICAL", text)
        data = json.loads(render_json(self.report))
        self.assertEqual(data["severity_counts"]["critical"], 1)


class TestHtmlEscaping(unittest.TestCase):
    def test_payloads_from_logs_are_escaped(self):
        # Logs are attacker-controlled. A report that rendered this raw would
        # run the attacker's script in the analyst's browser.
        line = ('192.0.2.1 - - [14/Mar/2026:10:00:00 +0000] "GET /s?q=<script>alert(1)</script> '
                'HTTP/1.1" 200 5 "-" "<img src=x onerror=alert(2)>"')
        parser = LogParser()
        events = parser.parse_lines([line], source_file="access.log")
        page = render_html(build_report(["access.log"], events, ParseStats()))
        self.assertNotIn("<script>alert(1)", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;script&gt;", page)


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_fail_on_exit_code(self):
        code, _, _ = self.run_cli(AUTH, "--year", "2026", "--fail-on", "critical")
        self.assertEqual(code, 1)

    def test_clean_exit_code(self):
        code, _, _ = self.run_cli(ACCESS, "--fail-on", "critical")
        self.assertEqual(code, 0)

    def test_min_severity_filter(self):
        _, out, _ = self.run_cli(AUTH, ACCESS, "--year", "2026", "--min-severity", "high", "--format", "json")
        severities = {a["severity"] for a in json.loads(out)["alerts"]}
        self.assertLessEqual(severities, {"critical", "high"})

    def test_html_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.html")
            code, _, err = self.run_cli(AUTH, "--year", "2026", "-f", "html", "-o", path)
            self.assertEqual(code, 0)
            with open(path, encoding="utf-8") as f:
                self.assertIn("<!DOCTYPE html>", f.read())

    def test_missing_file(self):
        code, _, err = self.run_cli("does-not-exist.log")
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_bad_off_hours(self):
        code, _, _ = self.run_cli(AUTH, "--off-hours", "nonsense")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
