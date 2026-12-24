import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import evidence_seal

HERE = Path(__file__).resolve().parent
CLI = HERE / "evidence_seal.py"


class EvidenceSealCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / "evidence"
        self.root.mkdir()
        (self.root / "nested").mkdir()
        (self.root / "nested" / "two.bin").write_bytes(b"\x00\xff")
        (self.root / "one.txt").write_bytes(b"example")
        self.manifest = self.base / "manifest.json"

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, action, root=None, manifest=None):
        return subprocess.run([sys.executable, str(CLI), action,
                               str(root or self.root), str(manifest or self.manifest)],
                              text=True, capture_output=True, timeout=10)

    def created(self):
        result = self.cli("create")
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(self.manifest.read_text())

    def test_both_hashes_and_size(self):
        data = self.created()
        item = data["files"]["one.txt"]
        self.assertEqual(item["size"], 7)
        self.assertEqual(item["sha256"], hashlib.sha256(b"example").hexdigest())
        self.assertEqual(item["sha512"], hashlib.sha512(b"example").hexdigest())
        self.assertEqual(len(data["files"]), 2)

    def test_clean_verification(self):
        self.created()
        result = self.cli("verify")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["unchanged"], 2)

    def test_modified_deleted_and_added(self):
        self.created()
        (self.root / "one.txt").write_bytes(b"EXAMPLE")
        (self.root / "nested" / "two.bin").unlink()
        (self.root / "new.txt").write_text("new")
        result = self.cli("verify")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["modified"], ["one.txt"])
        self.assertEqual(report["missing"], ["nested/two.bin"])
        self.assertEqual(report["new"], ["new.txt"])

    def test_deterministic_manifest(self):
        self.created()
        other = self.base / "other.json"
        result = self.cli("create", manifest=other)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.manifest.read_bytes(), other.read_bytes())

    def test_refuses_existing_manifest(self):
        self.created()
        original = self.manifest.read_bytes()
        self.assertEqual(self.cli("create").returncode, 2)
        self.assertEqual(self.manifest.read_bytes(), original)

    def test_refuses_internal_manifest(self):
        inside = self.root / "manifest.json"
        self.assertEqual(self.cli("create", manifest=inside).returncode, 2)
        self.assertFalse(inside.exists())

    def test_symlinks_not_followed(self):
        outside = self.base / "outside.txt"
        outside.write_text("not evidence")
        link = self.root / "link.txt"
        try:
            link.symlink_to(outside)
        except OSError:
            self.skipTest("Symlinks unavailable on this system")
        data = self.created()
        self.assertNotIn("link.txt", data["files"])
        self.assertEqual(data["skipped"]["link.txt"], "link_or_reparse")
        link.unlink()
        self.assertEqual(self.cli("verify").returncode, 1)

    def test_directory_link_not_followed(self):
        link = self.root / "external"
        external = self.base / "other"
        external.mkdir()
        (external / "private.txt").write_text("not evidence")
        try:
            link.symlink_to(external, target_is_directory=True)
        except OSError:
            self.skipTest("Symlinks unavailable on this system")
        data = self.created()
        self.assertEqual(data["skipped"]["external"], "link_or_reparse")
        self.assertNotIn("external/private.txt", data["files"])

    def test_root_link_refused(self):
        alternate = self.base / "alias"
        try:
            alternate.symlink_to(self.root, target_is_directory=True)
        except OSError:
            self.skipTest("Symlinks unavailable on this system")
        self.assertEqual(self.cli("create", root=alternate).returncode, 2)

    def test_rejects_traversal_manifest(self):
        data = self.created()
        data["files"]["../outside"] = data["files"]["one.txt"]
        self.manifest.write_text(json.dumps(data))
        self.assertEqual(self.cli("verify").returncode, 2)

    def test_rejects_duplicate_key_manifest(self):
        self.created()
        text = self.manifest.read_text()
        self.manifest.write_text(text.replace('"format":', '"format":"X","format":', 1))
        self.assertEqual(self.cli("verify").returncode, 2)

    def test_rejects_impossible_manifest_ancestor(self):
        data = self.created()
        data["files"]["one.txt/child"] = data["files"]["one.txt"]
        self.manifest.write_text(json.dumps(data))
        self.assertEqual(self.cli("verify").returncode, 2)

    def test_rejects_nonregular_manifest(self):
        self.manifest.mkdir()
        self.assertEqual(self.cli("verify").returncode, 2)

    def test_directory_mutation_aborts_scan(self):
        original = evidence_seal.hash_file

        def mutate(path, info):
            result = original(path, info)
            (self.root / "late.txt").write_text("late addition")
            # Force detectable directory metadata change even on coarse filesystems.
            os.utime(self.root, ns=(1_000_000_000, 1_000_000_000))
            return result

        with patch.object(evidence_seal, "hash_file", mutate):
            with self.assertRaisesRegex(evidence_seal.EvidenceError, "Directory changed"):
                evidence_seal.create(self.root, self.manifest)
        self.assertFalse(self.manifest.exists())

    def test_manifest_mutation_aborts_verification(self):
        self.created()
        original = evidence_seal.validate_manifest

        def mutate(data):
            result = original(data)
            self.manifest.write_text("{}")
            return result

        with patch.object(evidence_seal, "validate_manifest", mutate):
            with self.assertRaisesRegex(evidence_seal.EvidenceError, "Manifest changed"):
                evidence_seal.verify(self.root, self.manifest)

    def test_empty_evidence(self):
        empty = self.base / "empty"
        empty.mkdir()
        self.assertEqual(self.cli("create", root=empty).returncode, 0)
        self.assertEqual(self.cli("verify", root=empty).returncode, 0)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "Requires POSIX FIFO")
    def test_fifo_skipped(self):
        os.mkfifo(self.root / "pipe")
        data = self.created()
        self.assertEqual(data["skipped"]["pipe"], "non_regular")


if __name__ == "__main__":
    unittest.main(verbosity=2)
