import unittest
from pathlib import Path
from relicgate.api import verify_release


class ApiTest(unittest.TestCase):
    def test_public_api(self):
        root = Path(__file__).resolve().parents[1] / "examples" / "release"
        report = verify_release(root, sbom="bom.json", strict=True)
        self.assertEqual(report["status"], "pass", report)
        self.assertEqual(report["schema"], "relicgate/report/v1")

    def test_unsafe_manifest_option(self):
        root = Path(__file__).resolve().parents[1] / "examples" / "release"
        with self.assertRaises(ValueError):
            verify_release(root, manifest="../SHA256SUMS")
