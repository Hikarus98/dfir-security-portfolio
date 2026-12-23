import json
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

if __name__ == "__main__":
    unittest.main()
