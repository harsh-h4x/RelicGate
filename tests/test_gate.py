import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from relicgate.cli import InputError, inspect_sbom, parse_manifest, relname, verify


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.write("app.bin", b"synthetic release")
        self.write("bom.json", b'{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"sample"}]}')
        self.manifest("app.bin", "bom.json")

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def manifest(self, *names):
        self.write("SHA256SUMS", "".join(
            f"{hashlib.sha256((self.root / name).read_bytes()).hexdigest()}  {name}\n"
            for name in names).encode())

    def run_gate(self, **kwargs):
        opts = dict(manifest="SHA256SUMS", required_paths=[], sbom="bom.json", strict=True)
        opts.update(kwargs)
        return verify(self.root, **opts)

    def test_valid(self):
        report = self.run_gate()
        self.assertEqual(report["status"], "pass", report)
        self.assertEqual(report["sbom"]["entries"], 1)

    def test_determinism(self):
        self.assertEqual(self.run_gate(), self.run_gate())

    def test_mismatch(self):
        self.write("app.bin", b"changed")
        self.assertIn("hash_mismatch", {f["code"] for f in self.run_gate()["findings"]})

    def test_missing(self):
        (self.root / "app.bin").unlink()
        self.assertIn("artifact_unreadable", {f["code"] for f in self.run_gate()["findings"]})

    def test_extra(self):
        self.write("extra.txt", b"extra")
        self.assertIn("unlisted_file", {f["code"] for f in self.run_gate()["findings"]})

    def test_extra_allowed_in_non_strict(self):
        self.write("extra.txt", b"extra")
        self.assertEqual(self.run_gate(strict=False)["status"], "pass")

    def test_required(self):
        self.assertIn("required_missing", {f["code"] for f in self.run_gate(required_paths=["release.zip"])["findings"]})

    def test_nested_artifact(self):
        self.write("nested/info.txt", b"synthetic")
        self.manifest("app.bin", "bom.json", "nested/info.txt")
        report = self.run_gate()
        self.assertEqual(report["status"], "pass", report)

    def test_bad_sbom(self):
        self.write("bom.json", b'{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}')
        self.manifest("app.bin", "bom.json")
        self.assertIn("sbom_invalid", {f["code"] for f in self.run_gate()["findings"]})

    def test_valid_spdx(self):
        self.write("bom.json", b'{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"demo","packages":[{"name":"sample"}]}')
        self.manifest("app.bin", "bom.json")
        self.assertEqual(self.run_gate()["sbom"]["format"], "SPDX")

    def test_sbom_not_manifested(self):
        self.manifest("app.bin")
        self.assertIn("required_missing", {f["code"] for f in self.run_gate()["findings"]})

    def test_symlink(self):
        link = self.root / "link.bin"
        try:
            link.symlink_to(self.root / "app.bin")
        except OSError:
            self.skipTest("symlinks unavailable")
        self.manifest("app.bin", "bom.json", "link.bin")
        self.assertIn("artifact_unreadable", {f["code"] for f in self.run_gate()["findings"]})

    def test_manifest_self(self):
        self.write("SHA256SUMS", b"0" * 64 + b"  SHA256SUMS\n")
        self.assertEqual(self.run_gate()["status"], "error")

    def test_cli_exit_codes(self):
        command = [sys.executable, "-m", "relicgate", str(self.root), "--strict", "--sbom", "bom.json", "--format", "json"]
        for expected, mutation in [
            (0, lambda: None), (1, lambda: self.write("app.bin", b"mismatch")),
            (2, lambda: self.write("SHA256SUMS", b"bad manifest"))
        ]:
            mutation()
            p = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(p.returncode, expected, p.stderr)
            self.assertIn("schema", json.loads(p.stdout))


class ParserTests(unittest.TestCase):
    def test_path_rejections(self):
        for path in ("", "/etc/file", "../file", "a/../file", "a//file", "C:/file", "x\\file", "CON.txt", "a\x00b", "foo."):
            with self.subTest(path=path), self.assertRaises(InputError):
                relname(path)

    def test_manifest_case_collision(self):
        with self.assertRaises(InputError):
            parse_manifest(("1"*64+"  File\n"+"2"*64+"  file\n").encode())

    def test_manifest_binary_indicator(self):
        self.assertEqual(parse_manifest(("a"*64+" *artifact\r\n").encode()), {"artifact": "a"*64})

    def test_manifest_empty_malformed(self):
        for raw in (b"", b"0"*64 + b" wrong\n", b"\xff"):
            with self.subTest(raw=raw), self.assertRaises(InputError):
                parse_manifest(raw)

    def test_sbom_duplicate_keys(self):
        with self.assertRaises(InputError):
            inspect_sbom(b'{"bomFormat":"CycloneDX","bomFormat":"SPDX"}')

    def test_sbom_not_object(self):
        with self.assertRaises(InputError):
            inspect_sbom(b"[]")

    def test_sbom_nonstandard_constant(self):
        with self.assertRaises(InputError):
            inspect_sbom(b'{"x":NaN}')


if __name__ == "__main__":
    unittest.main()
