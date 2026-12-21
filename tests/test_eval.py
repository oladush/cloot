import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from rich.console import Console

from cloot.eval import evaluate, _match_field
from cloot.pipeline import Finding, mask


class EvaluationTests(unittest.TestCase):
    def report(self, secrets, json_out=True, show=False, summary_only=False):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            expected = [dict(password=value, username=None, destination=None)
                        for value in ("Match123", "Miss456")]
            (root / "ground_truth.json").write_text(json.dumps({
                "files": [dict(file="sample", expected=expected)]}))
            scanner = Mock()
            scanner.scan_paths.return_value = [
                Finding(str(root / "sample"), 1, value, "password", 1., "cnn",
                        destination=f"https://demo:{value}@example.invalid")
                for value in secrets]
            out = io.StringIO()
            with redirect_stdout(out), patch("cloot.ui.console", Console(file=out, width=160)):
                self.assertEqual(evaluate(scanner, folder, json_out, show, summary_only), 1)
            return out.getvalue()

    def test_summary_excludes_details_even_when_showing_values(self):
        report = json.loads(self.report(["Match123", "Extra789"], False, True, True))
        self.assertEqual(report, {"summary": dict(
            expected=2, found=1, matched=1, complete=0, partial=1,
            missed=1, extra=1, username_correct=1, destination_correct=0)})

    def test_mask_nested_metadata_without_mutating_finding(self):
        hit = Finding("file", 1, "Example123", "password", 1., "cnn",
                      metadata={"notes": [{"text": "embedded Example123"}], "count": 1})
        self.assertNotIn("Example123", json.dumps(hit.to_dict()))
        self.assertEqual(hit.to_dict()["metadata"]["count"], 1)
        self.assertIn("Example123", hit.metadata["notes"][0]["text"])

    def test_no_matches(self):
        summary = json.loads(self.report([]))["summary"]
        self.assertEqual(summary["matched"], 0)
        self.assertEqual(summary["missed"], 2)

    def test_report_visibility(self):
        for json_out in (False, True):
            for show in (False, True):
                output = self.report(["Match123", "Extra789"], json_out, show)
                for value in ("Match123", "Miss456", "Extra789"):
                    self.assertEqual(value in output, show)
                    if not show:
                        self.assertIn(mask(value), output)

    def test_empty_field_is_not_a_wildcard(self):
        self.assertFalse(_match_field(" ", "user"))
        self.assertFalse(_match_field("host", ""))
        self.assertTrue(_match_field("host", "https://HOST"))
