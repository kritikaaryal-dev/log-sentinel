import unittest
from datetime import datetime

from logsentinel.models import (
    AUTH_FAILURE, AUTH_SUCCESS, GROUP_ADD, INVALID_USER, LOG_CLEARED,
    SUDO, USER_CREATED, WEB_REQUEST,
)
from logsentinel.parsers import detect_format, parse_auth, parse_iso, parse_web, parse_windows
from pathlib import Path


class TestAuthParser(unittest.TestCase):
    def parse_one(self, line):
        events = list(parse_auth([line], year=2026))
        self.assertEqual(len(events), 1, f"expected one event from: {line}")
        return events[0]

    def test_failed_password(self):
        ev = self.parse_one("Dec  3 18:40:01 web01 sshd[123]: Failed password for root "
                            "from 203.0.113.5 port 51234 ssh2")
        self.assertEqual(ev.type, AUTH_FAILURE)
        self.assertEqual(ev.user, "root")
        self.assertEqual(ev.src_ip, "203.0.113.5")
        self.assertEqual(ev.host, "web01")
        self.assertEqual(ev.timestamp, datetime(2026, 12, 3, 18, 40, 1))

    def test_failed_password_invalid_user(self):
        ev = self.parse_one("Dec  3 18:40:01 web01 sshd[123]: Failed password for invalid "
                            "user admin from 203.0.113.5 port 51234 ssh2")
        self.assertEqual(ev.user, "admin")
        self.assertTrue(ev.extra["invalid_user"])

    def test_accepted_publickey(self):
        ev = self.parse_one("Dec 13 09:00:00 web01 sshd[9]: Accepted publickey for bob "
                            "from 10.0.0.5 port 2222 ssh2: ED25519 SHA256:abc")
        self.assertEqual(ev.type, AUTH_SUCCESS)
        self.assertEqual(ev.extra["method"], "publickey")

    def test_iso_timestamp_and_ipv6(self):
        ev = self.parse_one("2026-12-03T18:40:01.123456-06:00 web01 sshd[5]: Failed password "
                            "for root from 2001:db8::7 port 22 ssh2")
        self.assertEqual(ev.src_ip, "2001:db8::7")
        self.assertEqual(ev.timestamp, datetime(2026, 12, 3, 18, 40, 1, 123456))

    def test_invalid_user(self):
        ev = self.parse_one("Dec  3 18:40:01 web01 sshd[1]: Invalid user oracle from "
                            "198.51.100.2 port 4444")
        self.assertEqual(ev.type, INVALID_USER)

    def test_sudo(self):
        ev = self.parse_one("Dec  3 18:40:01 web01 sudo:   deploy : TTY=pts/1 ; "
                            "PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash")
        self.assertEqual(ev.type, SUDO)
        self.assertEqual(ev.user, "deploy")
        self.assertEqual(ev.extra["cmd"], "/bin/bash")

    def test_useradd_and_usermod(self):
        ev = self.parse_one("Dec  3 18:40:01 web01 useradd[77]: new user: name=backdoor, "
                            "UID=1005, GID=1005")
        self.assertEqual((ev.type, ev.user), (USER_CREATED, "backdoor"))
        ev = self.parse_one("Dec  3 18:41:01 web01 usermod[78]: add 'backdoor' to group 'sudo'")
        self.assertEqual((ev.type, ev.extra["group"]), (GROUP_ADD, "sudo"))

    def test_shadow_group_line_ignored(self):
        lines = ["Dec  3 18:41:01 web01 usermod[78]: add 'backdoor' to shadow group 'sudo'"]
        self.assertEqual(list(parse_auth(lines, year=2026)), [])

    def test_noise_ignored(self):
        lines = ["Dec  3 18:17:01 web01 CRON[5]: pam_unix(cron:session): session opened",
                 "garbage line", ""]
        self.assertEqual(list(parse_auth(lines, year=2026)), [])


class TestWebParser(unittest.TestCase):
    LINE = ('203.0.113.9 - - [01/Dec/2026:09:03:04 -0600] "GET /products?id=3%27 HTTP/1.1" '
            '500 512 "-" "sqlmap/1.8"')

    def test_combined(self):
        ev = next(parse_web([self.LINE]))
        self.assertEqual(ev.type, WEB_REQUEST)
        self.assertEqual(ev.src_ip, "203.0.113.9")
        self.assertEqual(ev.extra["status"], 500)
        self.assertEqual(ev.extra["path"], "/products?id=3%27")
        self.assertEqual(ev.extra["agent"], "sqlmap/1.8")
        self.assertEqual(ev.timestamp, datetime(2026, 12, 1, 9, 3, 4))

    def test_common_format_without_agent(self):
        line = '10.0.0.1 - frank [01/Dec/2026:09:03:04 -0600] "GET / HTTP/1.0" 200 2326'
        ev = next(parse_web([line]))
        self.assertEqual(ev.user, "frank")
        self.assertEqual(ev.extra["agent"], "")


class TestWindowsParser(unittest.TestCase):
    HEADER = "TimeCreated,EventID,Computer,User,SourceIP,LogonType,Group,Actor\n"

    def test_event_types(self):
        rows = [
            "2026-12-01T19:45:00.1234567-06:00,4625,pc,Administrator,10.0.50.50,3,,\n",
            "2026-12-01T19:46:00.0000000-06:00,4624,pc,Administrator,10.0.50.50,3,,\n",
            "2026-12-01T19:47:00.0000000-06:00,4720,pc,svc,,,,Administrator\n",
            "2026-12-01T19:48:00.0000000-06:00,4732,pc,svc,,,Administrators,Administrator\n",
            "2026-12-01T19:49:00.0000000-06:00,1102,pc,,,,,Administrator\n",
        ]
        events = list(parse_windows([self.HEADER] + rows))
        self.assertEqual([e.type for e in events],
                         [AUTH_FAILURE, AUTH_SUCCESS, USER_CREATED, GROUP_ADD, LOG_CLEARED])
        self.assertEqual(events[3].extra["group"], "Administrators")

    def test_machine_and_service_logons_skipped(self):
        rows = ["2026-12-01T12:00:00,4624,pc,PC$,-,3,,\n",
                "2026-12-01T12:00:00,4624,pc,SYSTEM,-,5,,\n",
                "2026-12-01T12:00:00,4688,pc,alice,,,,\n"]
        self.assertEqual(list(parse_windows([self.HEADER] + rows)), [])


class TestPowerShellCsv(unittest.TestCase):
    def test_bom_and_quoted_header(self):
        import tempfile
        from logsentinel.parsers import load_events
        content = ('﻿"TimeCreated","EventID","Computer","User","SourceIP","LogonType",'
                   '"Group","Actor"\n"2026-12-01T19:45:00.1234567-06:00","4625","pc",'
                   '"Administrator","10.0.50.50","3","",""\n')
        with tempfile.NamedTemporaryFile("w", suffix=".txt", encoding="utf-8",
                                         delete=False) as fh:
            fh.write(content)
        fmt, events = load_events(Path(fh.name))
        Path(fh.name).unlink()
        self.assertEqual(fmt, "windows")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].user, "Administrator")


class TestHelpers(unittest.TestCase):
    def test_parse_iso_variants(self):
        self.assertEqual(parse_iso("2026-12-01T19:45:00Z"), datetime(2026, 12, 1, 19, 45))
        self.assertEqual(parse_iso("2026-12-01T19:45:00.1234567-06:00"),
                         datetime(2026, 12, 1, 19, 45, 0, 123456))

    def test_detect_format(self):
        self.assertEqual(detect_format(Path("x.csv"), []), "windows")
        self.assertEqual(detect_format(Path("access.log"), [TestWebParser.LINE]), "web")
        self.assertEqual(detect_format(Path("auth.log"),
                                       ["Dec  3 18:40:01 h sshd[1]: hi"]), "auth")


if __name__ == "__main__":
    unittest.main()
