import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from trustcore_reverse_community.scanner import scan_text, scan_file, CUE_RULES, to_text

ROOT = Path(__file__).resolve().parents[1]

class CueTests(unittest.TestCase):
    def test_opt_in_preserves_default(self):
        default = scan_text("A worker pool is used.")
        self.assertEqual(default["findings"], [])
        self.assertNotIn("cue_inventory", default)
        self.assertEqual(scan_text("A worker pool is used.", include_cues=True)["cue_inventory"]["category_count"], 1)

    def test_synthetic_before_after(self):
        before = scan_file(ROOT / "examples/architecture-draft.md", include_cues=True)
        after = scan_file(ROOT / "examples/architecture-after.md", include_cues=True)
        self.assertEqual(before["cue_inventory"]["category_count"], len(CUE_RULES))
        self.assertEqual(before["summary"]["count"], 7)
        self.assertEqual(after["summary"]["count"], 0)
        self.assertIn("HUMAN REVIEW REQUIRED", to_text(after))

    def test_no_document_excerpt(self):
        secret = "EXAMPLE_MARKER_PRIVATE_1234"
        report = scan_text("The approval threshold is " + secret, include_cues=True)
        self.assertNotIn(secret, json.dumps(report))
        self.assertNotIn(secret, to_text(report))
        self.assertEqual(report["findings"][0]["id"], "CUE_AUTHORITY")

    def test_multiple_categories_one_line_and_case(self):
        report = scan_text("API GATEWAY using Redis; worker pool", include_cues=True)
        self.assertEqual([x["id"] for x in report["findings"]], ["CUE_COMPONENT", "CUE_DEPENDENCY"])
        self.assertEqual(report["cue_inventory"]["category_count"], 2)

    def test_literal_boundaries(self):
        self.assertEqual(scan_text("rediscovered preapproval", include_cues=True)["findings"], [])

    def test_secret_markers_still_work(self):
        report = scan_text("password=fictional-example\nworker pool", include_cues=True)
        self.assertEqual(report["findings"][0]["id"], "SECRET_ASSIGNMENT")
        self.assertEqual(report["summary"]["highest_severity"], "HIGH")

    def test_cli_selected_gate(self):
        args = [sys.executable, "-m", "trustcore_reverse_community", str(ROOT / "examples/architecture-draft.md"), "--architecture-cues", "--fail-on-findings"]
        run = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertEqual(json.loads(run.stdout)["cue_inventory"]["category_count"], 6)

    def test_reproducible_demo(self):
        result = subprocess.run([sys.executable, str(ROOT / "scripts/build_demo.py"), "--check"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
