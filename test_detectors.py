import unittest
from datetime import datetime, timedelta

from log_analyzer.detectors import (
    Thresholds,
    detect_brute_force,
    detect_off_hours_logins,
    detect_password_spraying,
    detect_request_flood,
    detect_root_login,
    detect_scanners,
    detect_success_after_failures,
    detect_web_attacks,
    run_rules,
)
from log_analyzer.models import LogEvent

T0 = datetime(2026, 3, 14, 12, 0, 0)


def failed(ip="192.0.2.1", user="root", seconds=0, invalid=False):
    return LogEvent(T0 + timedelta(seconds=seconds), "failed_login", ip=ip, user=user, invalid_user=invalid)


def accepted(ip="192.0.2.1", user="root", seconds=0, when=None):
    return LogEvent(when or T0 + timedelta(seconds=seconds), "accepted_login", ip=ip, user=user,
                    auth_method="password")


def http(path="/", status=200, ip="198.51.100.1", seconds=0.0, ua="Mozilla/5.0"):
    return LogEvent(T0 + timedelta(seconds=seconds), "http", ip=ip, method="GET", path=path,
                    status=status, user_agent=ua)


class TestBruteForce(unittest.TestCase):
    def test_burst_triggers(self):
        events = [failed(seconds=i * 10) for i in range(6)]
        [alert] = detect_brute_force(events, Thresholds())
        self.assertEqual((alert.severity, alert.count), ("high", 6))

    def test_slow_failures_do_not_trigger(self):
        # 6 failures, but an hour apart: a forgetful user, not an attack.
        events = [failed(seconds=i * 3600) for i in range(6)]
        self.assertEqual(detect_brute_force(events, Thresholds()), [])

    def test_threshold_is_configurable(self):
        events = [failed(seconds=i) for i in range(3)]
        self.assertEqual(len(detect_brute_force(events, Thresholds(brute_force_attempts=3))), 1)


class TestCompromise(unittest.TestCase):
    def test_success_after_failures_is_critical(self):
        events = [failed(user="deploy", seconds=i) for i in range(5)] + [accepted(user="deploy", seconds=60)]
        [alert] = detect_success_after_failures(events, Thresholds())
        self.assertEqual(alert.severity, "critical")
        self.assertEqual(alert.count, 6)  # 5 failures + the successful login
        self.assertEqual(alert.last_seen, T0 + timedelta(seconds=60))

    def test_typo_then_success_is_fine(self):
        events = [failed(user="alice"), accepted(user="alice", seconds=5)]
        self.assertEqual(detect_success_after_failures(events, Thresholds()), [])

    def test_success_from_different_ip_is_not_linked(self):
        events = [failed(seconds=i) for i in range(10)] + [accepted(ip="10.0.0.9", seconds=60)]
        self.assertEqual(detect_success_after_failures(events, Thresholds()), [])


class TestSpraying(unittest.TestCase):
    def test_many_usernames(self):
        users = ["admin", "test", "oracle", "pi", "git"]
        events = [failed(user=u, seconds=i, invalid=True) for i, u in enumerate(users)]
        [alert] = detect_password_spraying(events, Thresholds())
        self.assertEqual(alert.count, 5)

    def test_invalid_user_and_failed_lines_are_not_double_counted(self):
        events = []
        for i, u in enumerate(["a", "b", "c", "d", "e"]):
            events.append(LogEvent(T0, "invalid_user", ip="192.0.2.1", user=u, invalid_user=True))
            events.append(failed(user=u, seconds=i, invalid=True))
        self.assertEqual(detect_password_spraying(events, Thresholds())[0].count, 5)


class TestLoginRules(unittest.TestCase):
    def test_root_login(self):
        self.assertEqual(len(detect_root_login([accepted(user="root")], Thresholds())), 1)
        self.assertEqual(detect_root_login([accepted(user="alice")], Thresholds()), [])

    def test_off_hours(self):
        night = accepted(user="bob", when=datetime(2026, 3, 14, 3, 0))
        day = accepted(user="bob", when=datetime(2026, 3, 14, 14, 0))
        self.assertEqual(len(detect_off_hours_logins([night, day], Thresholds())), 1)

    def test_off_hours_window_across_midnight(self):
        t = Thresholds(off_hours_start=22, off_hours_end=6)
        late = accepted(when=datetime(2026, 3, 14, 23, 30))
        early = accepted(ip="192.0.2.9", when=datetime(2026, 3, 14, 5, 0))
        noon = accepted(ip="192.0.2.8", when=datetime(2026, 3, 14, 12, 0))
        self.assertEqual(len(detect_off_hours_logins([late, early, noon], t)), 2)


class TestWebAttacks(unittest.TestCase):
    def categories(self, path, ua="Mozilla/5.0"):
        alerts = detect_web_attacks([http(path=path, ua=ua)], Thresholds())
        return alerts[0].description if alerts else ""

    def test_sql_injection(self):
        self.assertIn("SQL injection", self.categories("/p?id=3%20UNION%20SELECT%20password%20FROM%20users"))
        self.assertIn("SQL injection", self.categories("/p?id=1'+OR+'1'='1"))

    def test_xss(self):
        self.assertIn("XSS", self.categories("/s?q=%3Cscript%3Ealert(1)%3C/script%3E"))

    def test_double_encoded_path_traversal(self):
        self.assertIn("Path traversal", self.categories("/dl?f=..%252f..%252fetc%252fpasswd"))

    def test_log4shell_in_user_agent(self):
        self.assertIn("Log4Shell", self.categories("/", ua="${jndi:ldap://x/a}"))

    def test_normal_requests_are_clean(self):
        for path in ["/", "/products?id=3", "/search?q=O'Brien+shoes", "/blog/union-station-review",
                     "/static/app.js", "/search?q=sleep+tips"]:
            self.assertEqual(self.categories(path), "", path)

    def test_successful_attack_is_called_out(self):
        [alert] = detect_web_attacks([http("/dl?f=../../etc/passwd", status=200)], Thresholds())
        self.assertIn("2xx", alert.description)

    def test_sensitive_file_probe_alone_is_medium(self):
        [alert] = detect_web_attacks([http("/.env", status=404)], Thresholds())
        self.assertEqual(alert.severity, "medium")


class TestScanningAndFloods(unittest.TestCase):
    def test_404_burst(self):
        events = [http(f"/guess{i}", status=404, seconds=i * 0.5) for i in range(25)]
        rules = {a.rule for a in detect_scanners(events, Thresholds())}
        self.assertIn("web_content_discovery", rules)

    def test_scanner_user_agent(self):
        [alert] = detect_scanners([http(ua="Mozilla/5.0 (compatible; Nikto/2.5)")], Thresholds())
        self.assertIn("nikto", alert.description)

    def test_flood(self):
        events = [http(seconds=i * 0.1) for i in range(301)]
        self.assertEqual(len(detect_request_flood(events, Thresholds())), 1)

    def test_normal_traffic_is_quiet(self):
        events = [http(seconds=i * 30) for i in range(100)]
        self.assertEqual(run_rules(events), [])


class TestOrdering(unittest.TestCase):
    def test_alerts_sorted_by_severity(self):
        events = ([failed(seconds=i) for i in range(6)] + [accepted(seconds=30)]
                  + [accepted(user="bob", when=datetime(2026, 3, 14, 2, 0), ip="10.0.0.1")])
        severities = [a.severity for a in run_rules(events)]
        self.assertEqual(severities, sorted(severities, key=["critical", "high", "medium", "low"].index))


if __name__ == "__main__":
    unittest.main()
