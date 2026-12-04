import unittest
from datetime import datetime, timedelta

from logsentinel.detectors import run_detections
from logsentinel.models import (
    AUTH_FAILURE, AUTH_SUCCESS, GROUP_ADD, LOG_CLEARED, SUDO, USER_CREATED,
    WEB_REQUEST, Event,
)

T0 = datetime(2026, 12, 1, 14, 0, 0)  # a Tuesday afternoon (business hours)


def ev(etype, seconds=0, ip=None, user=None, source="auth", **extra):
    return Event(timestamp=T0 + timedelta(seconds=seconds), source=source, type=etype,
                 raw=f"{etype} {ip} {user}", src_ip=ip, user=user, extra=extra)


def fails(n, ip="203.0.113.5", user="root", gap=2, start=0):
    return [ev(AUTH_FAILURE, start + i * gap, ip, user) for i in range(n)]


def web(path, seconds=0, ip="203.0.113.9", status=200, agent="Mozilla/5.0"):
    return ev(WEB_REQUEST, seconds, ip, source="web", path=path, status=status, agent=agent)


def rule_ids(alerts):
    return sorted(a.rule_id for a in alerts)


class TestAuthRules(unittest.TestCase):
    def test_brute_force_fires_at_threshold(self):
        alerts = run_detections(fails(5))
        self.assertIn("LS-AUTH-001", rule_ids(alerts))

    def test_below_threshold_is_quiet(self):
        self.assertEqual(run_detections(fails(4)), [])

    def test_slow_attempts_outside_window_are_quiet(self):
        self.assertEqual(run_detections(fails(10, gap=30)), [])

    def test_one_alert_per_burst(self):
        alerts = run_detections(fails(50))
        self.assertEqual(rule_ids(alerts), ["LS-AUTH-001"])
        self.assertEqual(len(alerts[0].evidence), 50)

    def test_two_separate_bursts(self):
        events = fails(6) + fails(6, start=3600)
        brute = [a for a in run_detections(events) if a.rule_id == "LS-AUTH-001"]
        self.assertEqual(len(brute), 2)

    def test_password_spray(self):
        events = [ev(AUTH_FAILURE, i * 20, "198.51.100.2", f"user{i}") for i in range(6)]
        self.assertEqual(rule_ids(run_detections(events)), ["LS-AUTH-002"])

    def test_success_after_brute_force_is_critical(self):
        events = fails(6) + [ev(AUTH_SUCCESS, 30, "203.0.113.5", "root")]
        alerts = run_detections(events)
        self.assertEqual(alerts[0].rule_id, "LS-AUTH-003")
        self.assertEqual(alerts[0].severity, "critical")

    def test_success_from_other_ip_not_flagged(self):
        events = fails(6) + [ev(AUTH_SUCCESS, 30, "10.0.0.8", "root")]
        self.assertNotIn("LS-AUTH-003", rule_ids(run_detections(events)))

    def test_off_hours_login(self):
        night = ev(AUTH_SUCCESS, -12 * 3600, "10.0.0.8", "bob")  # 02:00
        self.assertEqual(rule_ids(run_detections([night])), ["LS-AUTH-004"])
        cfg = {"off_hours": {"enabled": False}}
        self.assertEqual(run_detections([night], cfg), [])

    def test_allowlist(self):
        cfg = {"allowlist_ips": ["203.0.113.5"]}
        self.assertEqual(run_detections(fails(20), cfg), [])

    def test_config_override_threshold(self):
        cfg = {"brute_force": {"threshold": 10}}
        self.assertNotIn("LS-AUTH-001", rule_ids(run_detections(fails(6), cfg)))


class TestPrivilegeRules(unittest.TestCase):
    def test_backdoor_admin_account(self):
        events = [ev(USER_CREATED, 0, user="backdoor"),
                  ev(GROUP_ADD, 60, user="backdoor", group="sudo")]
        ids = rule_ids(run_detections(events))
        self.assertEqual(ids, ["LS-PRIV-002", "LS-PRIV-003", "LS-PRIV-004"])

    def test_normal_group_not_flagged(self):
        events = [ev(GROUP_ADD, 0, user="alice", group="docker")]
        self.assertEqual(run_detections(events), [])

    def test_risky_sudo(self):
        risky = ev(SUDO, 0, user="deploy", cmd="/bin/bash", runas="root")
        safe = ev(SUDO, 5, user="alice", cmd="/usr/bin/apt update", runas="root")
        self.assertEqual(rule_ids(run_detections([risky, safe])), ["LS-PRIV-001"])

    def test_log_cleared(self):
        alerts = run_detections([ev(LOG_CLEARED, 0, source="windows", actor="Administrator")])
        self.assertEqual((alerts[0].rule_id, alerts[0].severity), ("LS-EVADE-001", "critical"))


class TestWebRules(unittest.TestCase):
    def test_sql_injection_encoded(self):
        alerts = run_detections([web("/p?id=1%20UNION%20SELECT%20password%20FROM%20users")])
        self.assertEqual(alerts[0].title, "Web attack: SQL injection")
        self.assertEqual(alerts[0].severity, "high")

    def test_double_encoded_traversal(self):
        alerts = run_detections([web("/f?name=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
                                     status=403)])
        self.assertEqual(alerts[0].title, "Web attack: Path traversal")

    def test_xss(self):
        alerts = run_detections([web("/s?q=%3Cscript%3Ealert(1)%3C/script%3E")])
        self.assertEqual(alerts[0].title, "Web attack: Cross-site scripting")

    def test_normal_requests_quiet(self):
        events = [web(p, i) for i, p in enumerate(
            ["/", "/products?id=3", "/search?q=union+station+tickets", "/static/app.js"])]
        self.assertEqual(run_detections(events), [])

    def test_scanner_user_agent(self):
        alerts = run_detections([web("/", agent="Mozilla/5.00 (Nikto/2.5.0)")])
        self.assertEqual(rule_ids(alerts), ["LS-WEB-002"])

    def test_directory_scan(self):
        events = [web(f"/dir{i}", i, status=404) for i in range(25)]
        self.assertEqual(rule_ids(run_detections(events)), ["LS-WEB-003"])


class TestOrdering(unittest.TestCase):
    def test_most_severe_first(self):
        events = fails(6) + [ev(AUTH_SUCCESS, 30, "203.0.113.5", "root"),
                             ev(LOG_CLEARED, 40, source="windows")]
        sev = [a.severity for a in run_detections(events)]
        self.assertEqual(sev, sorted(sev, key=["critical", "high", "medium", "low"].index))


if __name__ == "__main__":
    unittest.main()
