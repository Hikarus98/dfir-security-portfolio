"""Independent regression checks for offline defensive portfolio tools."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from EvidenceSeal import evidence_seal as es
from LogLens import loglens as ll


class EvidenceSealRegression(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "evidence"
        self.root.mkdir()
        self.file = self.root / "example"
        self.file.write_bytes(b"abc")
        self.manifest = self.base / "manifest.json"

    def test_multi_chunk_hashes(self):
        data = bytes(range(256)) * 19
        self.file.write_bytes(data)
        with patch.object(es, "BUFFER", 7):
            result = es.create(self.root, self.manifest)["files"]["example"]
        self.assertEqual(result["size"], len(data))
        for alg in es.ALGORITHMS:
            self.assertEqual(result[alg], hashlib.new(alg, data).hexdigest())

    def test_invalid_manifest_shapes_and_paths(self):
        baseline = es.scan(self.root)
        variants = [
            None,
            dict(baseline, unexpected=True),
            dict(baseline, format="wrong"),
            dict(baseline, algorithms=[]),
            dict(baseline, files=[]),
            dict(baseline, files={"x": []}),
            dict(baseline, files={"x": dict(baseline["files"]["example"], size=True)}),
            dict(baseline, files={"x": dict(baseline["files"]["example"], size=-1)}),
            dict(baseline, files={"x": dict(baseline["files"]["example"], sha512=42)}),
            dict(baseline, skipped={"x": "unknown"}),
            dict(baseline, skipped={"example": "non_regular"}),
        ]
        for path in ["", "a\\b", "a:b", "a\x00b", "/absolute", "a//b", "a/../b", "a/./b"]:
            variants.append(dict(baseline, files={path: baseline["files"]["example"]}))
        for value in variants:
            with self.subTest(value=value):
                with self.assertRaises(es.EvidenceError):
                    es.validate_manifest(value)

    def test_mutation_between_stat_and_open(self):
        original = self.file.lstat()
        self.file.write_bytes(b"changed size")
        with self.assertRaisesRegex(es.EvidenceError, "changed while opening"):
            es.hash_file(self.file, original)

    def test_post_read_mutation_detected(self):
        original = self.file.lstat()
        real_new = es.hashlib.new
        class MutatingDigest:
            def __init__(self, alg):
                self.digest = real_new(alg)
            def update(self, chunk):
                self.digest.update(chunk)
                if self_file.stat().st_size == 3:
                    with self_file.open("ab") as stream:
                        stream.write(b"!")
            def hexdigest(self):
                return self.digest.hexdigest()
        self_file = self.file
        with patch.object(es.hashlib, "new", side_effect=MutatingDigest):
            with self.assertRaisesRegex(es.EvidenceError, "changed while hashing"):
                es.hash_file(self.file, original)

    def test_direct_cli_status_codes(self):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            self.assertEqual(es.main(["create", str(self.root), str(self.manifest)]), 0)
            self.assertEqual(es.main(["verify", str(self.root), str(self.manifest)]), 0)
            self.file.unlink()
            self.assertEqual(es.main(["verify", str(self.root), str(self.manifest)]), 1)
            self.assertEqual(es.main(["create", str(self.root), str(self.manifest)]), 2)
        self.assertIn("DIFFERENT", out.getvalue())

    def test_regular_file_cannot_be_root(self):
        with self.assertRaises(es.EvidenceError):
            es.scan(self.file)


class LogLensRegression(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.row = {
            "timestamp": "2024-04-01T12:00:00Z",
            "host": "lab-host",
            "username": "demo",
            "src_ip": "192.0.2.1",
            "event_type": "login_failed",
        }

    def test_strict_schema(self):
        for delta in [
            {"unknown": "ignored?"}, {"host": "  "}, {"username": 123},
            {"src_ip": "not-an-address"}, {"message": "a\x00b"},
            {"message": "x" * 4097}, {"event_type": "not valid!"},
            {"timestamp": "2024-04-01T12:00:00"}, {"timestamp": "2024-04-01T12:00:00+24:00"},
        ]:
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                ll.parse_event(dict(self.row, **delta), "test.jsonl", 1)
        row = dict(self.row)
        del row["host"]
        with self.assertRaises(ValueError):
            ll.parse_event(row, "test.jsonl", 2)

    def test_empty_and_invalid_extension(self):
        good = self.base / "empty.jsonl"
        good.write_text("\n\n", encoding="utf-8")
        self.assertEqual(ll.load(good), ([], []))
        bad = self.base / "unsupported.txt"
        bad.write_text("{}")
        with self.assertRaises(ValueError):
            ll.load(bad)
        with self.assertRaises(ValueError):
            ll.load(self.base / "missing.csv")

    def test_duplicate_json_and_duplicate_csv_headers(self):
        path = self.base / "dupe.jsonl"
        path.write_text('{"host":"a","host":"b"}\n' + json.dumps(self.row) + "\n")
        events, rejected = ll.load(path)
        self.assertEqual(len(events), 1)
        self.assertEqual(len(rejected), 1)
        self.assertIn("duplicate", rejected[0]["reason"])
        path = self.base / "dupe.csv"
        path.write_text("host,host,timestamp,username,src_ip,event_type\n")
        with self.assertRaises(ValueError):
            ll.load(path)

    def test_non_auth_event_ignored_and_window_rollover(self):
        def event(minute, line, kind="login_failed"):
            return ll.parse_event(dict(self.row, timestamp=f"2024-04-01T12:{minute:02}:00Z",
                                       event_type=kind), "events.jsonl", line)
        events = [event(0, 1), event(1, 2, "service_started"), event(11, 3),
                  event(12, 4), event(13, 5), event(14, 6, "login_success")]
        alerts = ll.analyze(events, threshold=3, window_minutes=3, success_minutes=5)
        self.assertEqual([a["type"] for a in alerts],
                         ["failed_login_burst", "success_after_failed_burst"])
        self.assertEqual(alerts[0]["count"], 3)

    def test_cli_empty_and_path_collisions(self):
        a = self.base / "a.csv"
        a.write_text("timestamp,host,username,src_ip,event_type\n")
        output = self.base / "report"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(ll.main([str(a), "--out", str(output)]), 0)
            self.assertEqual(ll.main([str(a), "--out", str(output)]), 1)
            self.assertEqual(ll.main([str(a), str(a), "--out", str(self.base / "other")]), 1)
            nested = self.base / "nested"
            nested.mkdir()
            b = nested / "a.csv"
            b.write_text(a.read_text())
            self.assertEqual(ll.main([str(a), str(b), "--out", str(self.base / "other")]), 1)
        summary = json.loads((output / "summary.json").read_text())
        self.assertIsNone(summary["timeline_start_utc"])

    def test_csv_formula_prefixes(self):
        for value in ["=1", "+1", "-1", "@cmd", "  =formula", "\ttext", "\ntext"]:
            self.assertEqual(ll.safe_csv(value), "'" + value)
        self.assertEqual(ll.safe_csv(123), 123)
        self.assertEqual(ll.safe_csv("safe"), "safe")


if __name__ == "__main__":
    unittest.main()
