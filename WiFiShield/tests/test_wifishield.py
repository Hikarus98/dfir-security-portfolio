import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import wifishield as wifi

class WiFiShieldTests(unittest.TestCase):
    def test_legacy(self):
        report = wifi.assess(wifi.read_config(ROOT / "samples/legacy-router.json"))
        self.assertEqual(report["summary"]["HIGH"], 7)
        self.assertEqual(report["summary"]["MEDIUM"], 1)
        self.assertEqual(report["summary"]["LOW"], 1)
        self.assertEqual(report["summary"]["UNKNOWN"], 0)
        severities = [wifi.SEVERITY_ORDER[x["severity"]] for x in report["findings"]]
        self.assertEqual(severities, sorted(severities))

    def test_hardened(self):
        report = wifi.assess(wifi.read_config(ROOT / "samples/hardened-router.json"))
        self.assertEqual(report["summary"]["INFO"], 9)
        self.assertEqual(report["summary"]["HIGH"], 0)
        self.assertTrue(report["limitations"])

    def test_unknowns(self):
        report = wifi.assess({})
        self.assertEqual(report["summary"]["UNKNOWN"], 9)
        self.assertEqual(report["summary"]["INFO"], 0)

    def test_input_secret_field_rejected(self):
        with self.assertRaises(wifi.ConfigError):
            wifi.assess({"wifi_password": "never-collect-this"})
        with self.assertRaises(wifi.ConfigError):
            wifi.assess({"passphrase_length": "never-collect-this"})

    def test_boolean_is_not_integer(self):
        with self.assertRaises(wifi.ConfigError):
            wifi.assess({"passphrase_length": True})
        with self.assertRaises(wifi.ConfigError):
            wifi.assess({"wps_enabled": 1})

    def test_unhashable_mode_and_length(self):
        with self.assertRaises(wifi.ConfigError):
            wifi.assess({"security_mode": []})
        with self.assertRaises(wifi.ConfigError):
            wifi.assess({"passphrase_length": 64})

    def test_guest_disabled_does_not_claim_isolation(self):
        report = wifi.assess({"guest_network_enabled": False, "guest_isolation_enabled": None})
        self.assertEqual(next(x for x in report["findings"] if x["id"] == "GUEST")["severity"], "INFO")

    def test_invalid_json_duplicates_and_size(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "fixture.json"
            for text in ['{"wps_enabled":true,"wps_enabled":false}', '{', ' ' * (wifi.MAX_BYTES + 1)]:
                p.write_text(text)
                with self.assertRaises(wifi.ConfigError):
                    wifi.read_config(p)

    def test_cli_json(self):
        p = subprocess.run([sys.executable, str(ROOT / "wifishield.py"), str(ROOT / "samples/legacy-router.json"), "--json"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["summary"]["HIGH"], 7)

    def test_cli_secret_not_echoed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "secret.json"
            p.write_text('{"wifi_password":"fiction-test-secret"}')
            result = subprocess.run([sys.executable, str(ROOT / "wifishield.py"), str(p)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("fiction-test-secret", result.stdout + result.stderr)

    def test_protocol_severity_matrix(self):
        expected = {
            "WPA3-Personal": "INFO", "WPA2-AES": "LOW",
            "WPA2/WPA3-Personal": "MEDIUM", "WPA2-TKIP": "HIGH",
            "WPA": "HIGH", "WEP": "HIGH", "Open": "HIGH", None: "UNKNOWN",
        }
        for mode, severity in expected.items():
            with self.subTest(mode=mode):
                report = wifi.assess({"security_mode": mode})
                self.assertEqual(next(x for x in report["findings"] if x["id"] == "ENC")["severity"], severity)

    def test_passphrase_boundaries(self):
        for length, severity in [(0, "HIGH"), (11, "HIGH"), (12, "MEDIUM"), (15, "MEDIUM"), (16, "INFO"), (63, "INFO"), (None, "UNKNOWN")]:
            with self.subTest(length=length):
                report = wifi.assess({"security_mode": "WPA2-AES", "passphrase_length": length})
                self.assertEqual(next(x for x in report["findings"] if x["id"] == "LENGTH")["severity"], severity)

    def test_open_mode_cannot_report_passphrase_as_good(self):
        for length, unique in [(20, True), (0, False), (None, None)]:
            with self.subTest(length=length, unique=unique):
                report = wifi.assess({"security_mode": "Open", "passphrase_length": length, "passphrase_unique": unique})
                by_id = {x["id"]: x for x in report["findings"]}
                self.assertEqual(by_id["ENC"]["severity"], "HIGH")
                for id_ in ["LENGTH", "UNIQUE"]:
                    self.assertEqual(by_id[id_]["severity"], "UNKNOWN")
                    self.assertIn("not applicable", by_id[id_]["finding"])

    def test_guest_isolation_matrix(self):
        for enabled in [None, False, True]:
            for isolation in [None, False, True]:
                with self.subTest(enabled=enabled, isolation=isolation):
                    report = wifi.assess({"guest_network_enabled": enabled, "guest_isolation_enabled": isolation})
                    expected = "UNKNOWN" if enabled is None else ("INFO" if enabled is False or isolation is True else ("MEDIUM" if isolation is False else "UNKNOWN"))
                    self.assertEqual(next(x for x in report["findings"] if x["id"] == "GUEST")["severity"], expected)

    def test_wrong_value_types(self):
        for field in wifi.FIELDS:
            for value in [[], {}, "fiction-test-secret"]:
                with self.subTest(field=field, value=value):
                    with self.assertRaises(wifi.ConfigError) as exc:
                        wifi.assess({field: value})
                    self.assertNotIn("fiction-test-secret", str(exc.exception))
        for value in [-1, 64, 1.0]:
            with self.assertRaises(wifi.ConfigError):
                wifi.assess({"passphrase_length": value})

    def test_non_object_and_extreme_json_cli_fail_cleanly(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixture.json"
            malformed = [b'null', b'[]', b'"fiction-test-secret"', b'{"wps_enabled":NaN}', b'{"wps_enabled":Infinity}',
                         b'{"passphrase_length":' + b'9' * 5000 + b'}',
                         b'[' * 10000 + b']' * 10000,
                         b'{"security_mode":"\xff"}']
            for raw in malformed:
                with self.subTest(size=len(raw)):
                    path.write_bytes(raw)
                    result = subprocess.run([sys.executable, str(ROOT / "wifishield.py"), str(path)], capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, "")
                    self.assertTrue(result.stderr.startswith("Error: "))
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertNotIn("fiction-test-secret", result.stderr)
                    self.assertNotIn(str(path), result.stderr)

    def test_report_counts_deterministic_and_complete(self):
        config = {"remote_admin_enabled": True, "passphrase_unique": False, "security_mode": "WPA2-AES", "guest_network_enabled": False}
        report = wifi.assess(config)
        self.assertEqual(report, wifi.assess(dict(reversed(list(config.items())))))
        self.assertEqual(sum(report["summary"].values()), len(report["findings"]))
        self.assertEqual(len({x["id"] for x in report["findings"]}), 9)
        for severity, count in report["summary"].items():
            self.assertEqual(count, sum(x["severity"] == severity for x in report["findings"]))
        rendered = wifi.format_report(report)
        self.assertIn("LIMITATIONS", rendered)
        for finding in report["findings"]:
            self.assertIn(f"[{finding['severity']}] {finding['id']}:", rendered)

    def test_missing_file_cli_safe_error(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fiction-test-secret.json"
            result = subprocess.run([sys.executable, str(ROOT / "wifishield.py"), str(path)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("fiction-test-secret", result.stderr)

    def test_cli_directory_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            result = subprocess.run([sys.executable, str(ROOT / "wifishield.py"), d], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertIn("regular file", result.stderr)
            self.assertNotIn(d, result.stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX named pipes")
    def test_cli_fifo_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixture.json"
            os.mkfifo(path)
            result = subprocess.run([sys.executable, str(ROOT / "wifishield.py"), str(path)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertIn("regular file", result.stderr)
            self.assertNotIn(str(path), result.stderr)

    def test_regular_file_and_symlink_policy(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "fixture.json"
            path.write_text("{}")
            self.assertEqual(wifi.assess(wifi.read_config(path))["summary"]["UNKNOWN"], 9)
            alias = Path(d) / "alias.json"
            try:
                alias.symlink_to(path)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation unavailable")
            with self.assertRaises(wifi.ConfigError):
                wifi.read_config(alias)

if __name__ == "__main__":
    unittest.main()
