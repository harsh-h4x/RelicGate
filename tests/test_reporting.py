import unittest
import subprocess
import sys
from pathlib import Path

from relicgate.api import verify_release
from relicgate.reporting import render_markdown


class ReportTests(unittest.TestCase):
    def test_fixture_markdown(self):
        root = Path(__file__).resolve().parents[1] / "examples" / "release"
        report = verify_release(root, sbom="bom.json", strict=True)
        rendered = render_markdown(report)
        self.assertIn("Status: **PASS**", rendered)
        self.assertIn("Observed SHA-256", rendered)
        self.assertIn("CycloneDX", rendered)
        self.assertEqual(rendered, render_markdown(report))

    def test_unsafe_rendering_is_escaped(self):
        data = {"status": "fail", "artifacts": [], "sbom": None,
                "findings": [{"path": "[x](url)|<img>\nnewline", "code": "bad", "message": "<script>\r"}]}
        result = render_markdown(data)
        self.assertNotIn("<img>", result)
        self.assertNotIn("<script>", result)
        self.assertIn("&lt;img&gt;", result)
        self.assertIn(r"\|", result)
        self.assertNotIn("\nnewline", result)
        self.assertNotIn("[x](url)", result)

    def test_cli_preserves_exit_code(self):
        root = Path(__file__).resolve().parents[1] / "examples" / "release"
        command = [sys.executable, "-m", "relicgate", str(root), "--format", "markdown"]
        passed = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(passed.returncode, 0)
        self.assertIn("**PASS**", passed.stdout)
        failed = subprocess.run(command + ["--require", "missing.txt"], capture_output=True, text=True)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("**FAIL**", failed.stdout)
