import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from relicgate.api import verify_with_policy
from relicgate.cli import InputError, inspect_sbom, relname
from relicgate.policy import MAX_POLICY_BYTES, load_policy, merge_policy, parse_policy
from relicgate.reporting import render_jsonl

ROOT = Path(__file__).resolve().parents[1]
BASE = {"schema": "relicgate/policy/v1"}


class PolicyTests(unittest.TestCase):
    def parse(self, **kwargs):
        return parse_policy(json.dumps(BASE | kwargs).encode())

    def test_default_policy(self):
        p = self.parse()
        self.assertEqual(p.manifest, "SHA256SUMS")
        self.assertEqual(p.required, ())
        self.assertFalse(p.strict)

    def test_policy_fixture(self):
        report = verify_with_policy(ROOT / "examples/release", ROOT / "examples/policies/strict-release.json")
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["sbom"]["entries"], 1)

    def test_unknown_field(self):
        with self.assertRaises(InputError):
            self.parse(strcit=True)

    def test_unknown_version(self):
        with self.assertRaises(InputError):
            parse_policy(b'{"schema":"relicgate/policy/v2"}')

    def test_policy_type_and_paths(self):
        for opts in ({"strict":1}, {"required":"app.zip"}, {"required":[1]}, {"sbom":"../file"},
                     {"required":["File", "file"]}, {"required":["x"]*129}, {"manifest":None}):
            with self.subTest(opts=opts), self.assertRaises(InputError):
                self.parse(**opts)

    def test_duplicate_field(self):
        with self.assertRaises(InputError):
            parse_policy(b'{"schema":"relicgate/policy/v1","strict":true,"strict":false}')

    def test_invalid_data(self):
        for raw in (b"[]", b"\xff", b"{", b" "*(MAX_POLICY_BYTES+1)):
            with self.subTest(), self.assertRaises(InputError):
                parse_policy(raw)

    def test_policy_merge_only_adds_constraints(self):
        p = self.parse(required=["demo.txt"], sbom="bom.json", strict=True)
        result = merge_policy(p, required=["new.txt"], strict=False)
        self.assertEqual(result.required, ("demo.txt","new.txt"))
        self.assertTrue(result.strict)
        self.assertEqual(result.sbom, "bom.json")

    def test_policy_conflict(self):
        p = self.parse(manifest="HASHES", sbom="bom.json")
        for opts in ({"manifest":"SHA256SUMS"}, {"sbom":"other.json"}):
            with self.subTest(opts=opts), self.assertRaises(InputError):
                merge_policy(p, **opts)

    def test_policy_file_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path/"a.json").write_text(json.dumps(BASE))
            try:
                (path/"b.json").symlink_to(path/"a.json")
            except OSError:
                self.skipTest("symlinks unavailable")
            with self.assertRaises(InputError):
                load_policy(path/"b.json")

    def test_jsonl_has_all_records(self):
        report = verify_with_policy(ROOT/"examples/release", ROOT/"examples/policies/strict-release.json")
        records = [json.loads(line) for line in render_jsonl(report).splitlines()]
        self.assertEqual(records[0]["schema"], "relicgate/report-jsonl/v1")
        self.assertEqual(records[0]["status"], "pass")
        self.assertEqual([r["record_type"] for r in records], ["summary","artifact","artifact"])
        self.assertEqual(render_jsonl(report), render_jsonl(report))

    def test_cli_policy_failure_exit_codes(self):
        args = [sys.executable,"-m","relicgate",str(ROOT/"examples/release"),
                "--policy",str(ROOT/"examples/policies/strict-release.json"),"--format","jsonl"]
        good = subprocess.run(args,capture_output=True,text=True)
        self.assertEqual(good.returncode,0, good.stderr)
        bad = subprocess.run(args+["--require","nope.txt"],capture_output=True,text=True)
        self.assertEqual(bad.returncode,1,bad.stderr)
        self.assertEqual(json.loads(bad.stdout.splitlines()[0])["status"],"fail")
        conflict = subprocess.run(args+["--sbom","other.json"],capture_output=True,text=True)
        self.assertEqual(conflict.returncode,2,conflict.stderr)

    def test_unicode_path_and_metadata(self):
        for name in ("a\u202eb", "e\u0301.txt", "a\x85b"):
            with self.subTest(name=name), self.assertRaises(InputError):
                relname(name)
        malformed = {"bomFormat":"CycloneDX","specVersion":"1.5\u001b[0m","components":[{"name":"demo"}]}
        with self.assertRaises(InputError):
            inspect_sbom(json.dumps(malformed).encode())
