import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from logsentinel.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([str(a) for a in args])
        return code, out.getvalue()

    def test_end_to_end_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_path, json_path = Path(tmp) / "r.html", Path(tmp) / "a.json"
            code, out = self.run_cli(SAMPLES / "auth.log", SAMPLES / "access.log",
                                     SAMPLES / "windows_security.csv", "--year", "2026",
                                     "--html", html_path, "--json", json_path)
            self.assertEqual(code, 0)
            self.assertIn("CRITICAL", out)
            data = json.loads(json_path.read_text())
            self.assertGreater(len(data["alerts"]), 10)
            techniques = {a["technique_id"] for a in data["alerts"]}
            self.assertTrue({"T1110", "T1110.001", "T1110.003", "T1190",
                             "T1136.001", "T1070.001"} <= techniques)
            self.assertIn("LogSentinel security report", html_path.read_text())

    def test_fail_on_exit_code(self):
        code, _ = self.run_cli(SAMPLES / "auth.log", "--year", "2026", "-q",
                               "--fail-on", "critical")
        self.assertEqual(code, 2)

    def test_min_severity_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "a.json"
            self.run_cli(SAMPLES / "auth.log", "--year", "2026", "-q",
                         "--min-severity", "critical", "--json", json_path)
            sev = {a["severity"] for a in json.loads(json_path.read_text())["alerts"]}
            self.assertEqual(sev, {"critical"})

    def test_missing_file(self):
        code, _ = self.run_cli("does-not-exist.log", "-q")
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
