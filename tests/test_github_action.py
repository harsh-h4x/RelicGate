"""Synthetic command-line tests for the exact composite-action entry point."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "github_action_verify.py"
EXPECTED_KEYS = {"schema", "status", "artifacts", "findings", "integrity_only"}


@unittest.skipUnless(sys.platform == "linux", "Linux action")
class TestCompositeAction(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name)
        self.stage = self.workspace / "release-artifacts"
        self.stage.mkdir()
        self.sample = self.stage / "demo.txt"
        self.sample.write_bytes(b"synthetic fixture\n")
        self.manifest = self.stage / "SHA256SUMS"
        self.digest = hashlib.sha256(self.sample.read_bytes()).hexdigest()
        self.manifest.write_text(f"{self.digest}  demo.txt\n", encoding="utf-8")

    def invoke(self, code, status, arg=None):
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), str(arg or self.workspace)],
            check=False, capture_output=True, text=True, timeout=10
        )
        self.assertEqual(proc.returncode, code, proc.stderr)
        self.assertEqual(proc.stderr, "")
        report = json.loads(proc.stdout)
        self.assertEqual(set(report), EXPECTED_KEYS)
        self.assertEqual(report["schema"], "relicgate/github-action-summary/v1")
        self.assertEqual(report["status"], status)
        self.assertIs(report["integrity_only"], True)
        self.assertNotIn("demo.txt", proc.stdout)
        self.assertNotIn(self.digest, proc.stdout)
        return report

    def test_pass_and_unchanged(self):
        before = {p.name: p.read_bytes() for p in self.stage.iterdir()}
        result = self.invoke(0, "pass")
        self.assertEqual(result["artifacts"], 1)
        self.assertEqual(result["findings"], 0)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.stage.iterdir()})

    def test_tampered_fixture(self):
        self.sample.write_bytes(b"changed synthetic fixture\n")
        self.assertEqual(self.invoke(1, "fail")["findings"], 1)

    def test_unlisted_fixture(self):
        (self.stage / "extra.txt").write_text("synthetic")
        self.assertEqual(self.invoke(1, "fail")["findings"], 1)

    def test_missing_manifest(self):
        self.manifest.unlink()
        self.invoke(2, "error")

    def test_bad_manifest(self):
        self.manifest.write_text("not a checksum\n")
        self.invoke(2, "error")

    def test_traversal_rejected(self):
        self.manifest.write_text(f"{self.digest}  ../synthetic.txt\n")
        self.invoke(2, "error")

    def test_symlink_artifact_rejected(self):
        self.sample.unlink()
        fixture = self.workspace / "outside.txt"
        fixture.write_text("synthetic fixture\n")
        self.sample.symlink_to(fixture)
        self.invoke(1, "fail")

    def test_symlink_staging_rejected(self):
        other = self.workspace / "synthetic"
        self.stage.rename(other)
        self.stage.symlink_to(other, target_is_directory=True)
        self.invoke(2, "error")

    def test_missing_workspace(self):
        self.invoke(2, "error", self.workspace / "missing")


if __name__ == "__main__":
    unittest.main()
