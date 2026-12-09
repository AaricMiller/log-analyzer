import gzip
import os
import tempfile
import unittest
from datetime import datetime

from log_analyzer.parsers import LogParser


class TestAuthLogParsing(unittest.TestCase):
    def setUp(self):
        self.parser = LogParser(year=2026)

    def parse(self, line):
        return self.parser.parse_line(line)

    def test_failed_password(self):
        [e] = self.parse("Mar 14 02:14:03 web01 sshd[1234]: Failed password for root "
                         "from 203.0.113.45 port 55412 ssh2")
        self.assertEqual((e.kind, e.user, e.ip), ("failed_login", "root", "203.0.113.45"))
        self.assertFalse(e.invalid_user)
        self.assertEqual(e.timestamp, datetime(2026, 3, 14, 2, 14, 3))

    def test_failed_password_for_invalid_user(self):
        [e] = self.parse("Mar  4 11:40:02 web01 sshd[99]: Failed password for invalid user admin "
                         "from 198.51.100.23 port 64413 ssh2")
        self.assertTrue(e.invalid_user)
        self.assertEqual(e.user, "admin")
        self.assertEqual(e.timestamp.day, 4)  # single-digit day padded with a space

    def test_accepted_publickey(self):
        [e] = self.parse("Mar 14 09:01:00 web01 sshd[5]: Accepted publickey for alice "
                         "from 192.168.1.21 port 40000 ssh2")
        self.assertEqual((e.kind, e.auth_method), ("accepted_login", "publickey"))

    def test_invalid_user_line(self):
        [e] = self.parse("Mar 14 11:40:00 web01 sshd[7]: Invalid user oracle from 198.51.100.23 port 1")
        self.assertEqual(e.kind, "invalid_user")

    def test_message_repeated_expands(self):
        events = self.parse("Mar 14 02:15:00 web01 sshd[7]: message repeated 3 times: "
                            "[ Failed password for root from 203.0.113.45 port 1 ssh2]")
        self.assertEqual(len(events), 3)

    def test_ipv6_address(self):
        [e] = self.parse("Mar 14 02:15:00 web01 sshd[7]: Failed password for root "
                         "from 2001:db8::1 port 22 ssh2")
        self.assertEqual(e.ip, "2001:db8::1")

    def test_iso_timestamp(self):
        [e] = self.parse("2026-03-14T03:12:45.123456+00:00 web01 sshd[1]: Accepted password "
                         "for deploy from 192.0.2.77 port 5 ssh2")
        self.assertEqual(e.timestamp, datetime(2026, 3, 14, 3, 12, 45, 123456))

    def test_irrelevant_lines_are_ignored_not_unrecognised(self):
        self.assertEqual(self.parse("Mar 14 00:00:00 web01 CRON[1]: session opened for user root"), [])
        self.assertEqual(self.parse("Mar 14 00:00:00 web01 sshd[1]: Server listening on 0.0.0.0"), [])
        self.assertIsNone(self.parse("this is not a log line"))

    def test_year_rollover(self):
        events = self.parser.parse_lines([
            "Dec 31 23:59:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
            "Jan  1 00:01:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
        ])
        self.assertEqual([e.timestamp.year for e in events], [2026, 2027])

    def test_stats_and_line_numbers(self):
        events = self.parser.parse_lines([
            "garbage",
            "",
            "Mar 14 00:00:00 web01 CRON[1]: noise",
            "Mar 14 02:14:03 web01 sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2",
        ], source_file="auth.log")
        s = self.parser.stats
        self.assertEqual((s.total_lines, s.parsed, s.ignored, s.unrecognised), (3, 1, 1, 1))
        self.assertEqual((events[0].source_file, events[0].line_no), ("auth.log", 4))


class TestAccessLogParsing(unittest.TestCase):
    def setUp(self):
        self.parser = LogParser()

    def test_combined_format(self):
        [e] = self.parser.parse_line(
            '203.0.113.9 - - [14/Mar/2026:13:20:01 +0000] "GET /admin?x=1 HTTP/1.1" 404 162 '
            '"-" "gobuster/3.6"')
        self.assertEqual((e.kind, e.method, e.path, e.status, e.user_agent),
                         ("http", "GET", "/admin?x=1", 404, "gobuster/3.6"))
        self.assertEqual(e.timestamp, datetime(2026, 3, 14, 13, 20, 1))

    def test_common_format_without_user_agent(self):
        [e] = self.parser.parse_line('10.0.0.1 - bob [14/Mar/2026:13:20:01 -0500] "POST /login HTTP/1.0" 200 5')
        self.assertIsNone(e.user_agent)
        self.assertEqual(e.method, "POST")

    def test_malformed_request_line(self):
        [e] = self.parser.parse_line(
            '203.0.113.200 - - [14/Mar/2026:04:44:02 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"')
        self.assertIsNone(e.method)
        self.assertEqual(e.status, 400)


class TestFiles(unittest.TestCase):
    def test_gzip_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "auth.log.1.gz")
            with gzip.open(path, "wt") as f:
                f.write("Mar 14 02:14:03 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n")
            self.assertEqual(len(LogParser(2026).parse_file(path)), 1)


if __name__ == "__main__":
    unittest.main()
