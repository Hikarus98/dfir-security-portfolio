"""Isolated subprocess smoke tests for the four documented offline CLIs."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class TestOfflineCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="portfolio CLI ")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name).resolve() / "తెలుగు test"
        self.work.mkdir()

    def invoke(self, tool, entrypoint, *args, expected=0, encoding="utf-8"):
        env = {**os.environ, "PYTHONIOENCODING": encoding, "PYTHONDONTWRITEBYTECODE": "1"}
        result = subprocess.run(
            [sys.executable, str(ROOT / tool / entrypoint), *map(str, args)],
            cwd=self.work, env=env, capture_output=True, text=True,
            encoding=encoding, errors="replace", timeout=30,
        )
        self.assertEqual(result.returncode, expected, result.stdout + "\n" + result.stderr)
        self.assertNotIn("Traceback (most recent call last)", result.stderr)
        return result

    def test_help_and_missing_arguments(self):
        for tool, script in [
            ("EvidenceSeal", "evidence_seal.py"), ("LogLens", "loglens.py"),
            ("PhishLens", "phishlens.py"), ("WiFiShield", "wifishield.py"),
        ]:
            with self.subTest(tool=tool):
                self.assertIn("usage:", self.invoke(tool, script, "--help").stdout)
                self.assertIn("usage:", self.invoke(tool, script, expected=2).stderr)

    def test_evidence_create_verify_modify_and_no_overwrite(self):
        evidence = self.work / "evidence"
        evidence.mkdir()
        source = evidence / "తెలుగు report.txt"
        source.write_bytes(b"original\n")
        manifest = self.work / "manifest.json"
        tool, script = "EvidenceSeal", "evidence_seal.py"
        created = json.loads(self.invoke(tool, script, "create", evidence, manifest).stdout)
        self.assertEqual(created["status"], "CREATED")
        old = manifest.read_bytes()
        self.assertEqual(json.loads(self.invoke(tool, script, "verify", evidence, manifest).stdout)["status"], "MATCH")
        self.invoke(tool, script, "create", evidence, manifest, expected=2)
        self.assertEqual(manifest.read_bytes(), old)
        source.write_bytes(b"changed\n")
        report = json.loads(self.invoke(tool, script, "verify", evidence, manifest, expected=1).stdout)
        self.assertEqual(report["modified"], [source.name])
        self.assertEqual(source.read_bytes(), b"changed\n")

    def test_loglens_reports_and_no_overwrite(self):
        tool, script = "LogLens", "loglens.py"
        inp = self.work / "synthetic logs.jsonl"
        shutil.copyfile(ROOT / tool / "samples/auth.jsonl", inp)
        out = self.work / "generated reports"
        self.invoke(tool, script, inp, "--out", out)
        expected_files = {"timeline.csv", "timeline.jsonl", "summary.json", "alerts.json", "rejected.json"}
        self.assertEqual({p.name for p in out.iterdir()}, expected_files)
        self.assertEqual(len((out / "timeline.jsonl").read_text(encoding="utf-8").splitlines()), 6)
        self.assertEqual(len(json.loads((out / "alerts.json").read_text(encoding="utf-8"))), 2)
        original = (out / "summary.json").read_bytes()
        self.invoke(tool, script, inp, "--out", out, expected=1)
        self.assertEqual((out / "summary.json").read_bytes(), original)

    def test_loglens_restricted_console_encoding(self):
        tool, script = "LogLens", "loglens.py"
        inp = ROOT / tool / "samples/auth.jsonl"
        out = self.work / "reports"
        result = self.invoke(tool, script, inp, "--out", out, encoding="cp1252")
        self.assertIn("6 events", result.stdout)
        self.assertTrue((out / "summary.json").is_file())

    def test_phishlens_offline_json(self):
        tool, script = "PhishLens", "phishlens.py"
        inp = self.work / "synthetic email.eml"
        shutil.copyfile(ROOT / tool / "samples/benign.eml", inp)
        original = inp.read_bytes()
        result = json.loads(self.invoke(tool, script, inp).stdout)
        self.assertEqual(result["input_bytes"], len(original))
        self.assertEqual(inp.read_bytes(), original)
        self.invoke(tool, script, self.work / "missing.eml", expected=2)

    def test_wifishield_metadata_and_invalid_input(self):
        tool, script = "WiFiShield", "wifishield.py"
        inp = self.work / "router config.json"
        shutil.copyfile(ROOT / tool / "samples/hardened-router.json", inp)
        original = inp.read_bytes()
        result = json.loads(self.invoke(tool, script, inp, "--json").stdout)
        self.assertEqual(result["tool"], "WiFiShield")
        self.assertIn("findings", result)
        self.assertEqual(inp.read_bytes(), original)
        invalid = self.work / "invalid.json"
        invalid.write_bytes(b"{")
        self.invoke(tool, script, invalid, "--json", expected=2)


if __name__ == "__main__":
    unittest.main()
