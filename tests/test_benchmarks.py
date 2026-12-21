import unittest
from unittest.mock import Mock

from benchmarks.clean_files import corpus, measure
from train.audit_split import audit


class BenchmarkTests(unittest.TestCase):
    def test_multiple_alerts_count_once_per_file(self):
        scanner = Mock()
        scanner.iter_paths.return_value = [("a", [1, 2]), ("b", [])]
        result = measure(scanner, ["a", "b"])
        self.assertEqual((result["flagged"], result["alerts"]), (1, 2))

    def test_skipped_file_invalidates_run(self):
        scanner = Mock()
        scanner.iter_paths.return_value = []
        with self.assertRaises(RuntimeError):
            measure(scanner, ["a"])

    def test_duplicate_path_cannot_replace_missing_file(self):
        scanner = Mock()
        scanner.iter_paths.return_value = [("a", []), ("a", [])]
        with self.assertRaises(RuntimeError):
            measure(scanner, ["a", "b"])

    def test_extended_corpus_is_unique_and_repeatable(self):
        rows = list(corpus(True))
        self.assertEqual(rows, list(corpus(True)))
        self.assertEqual(len(rows), 1066)
        self.assertEqual(len({text for _, text in rows}), len(rows))

    def test_scan_failure_propagates(self):
        scanner = Mock()
        scanner.iter_paths.side_effect = OSError("read failed")
        with self.assertRaises(OSError):
            measure(scanner, ["a"])

    def test_overlap_counts_rows_and_unique_unseen(self):
        rows = [{"fragment": x} for x in [" a ", "a", "b", "b"] + ["a"] * 76]
        result = audit(rows)
        self.assertEqual(result["overlap"], 2)
        self.assertEqual(result["unique_unseen"], 1)


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        from benchmarks.clean_files import MODES, fingerprint
        run = dict(flagged=1, alerts=2, seconds=1.0)
        self.rows = [dict(mode=mode, corpus=fingerprint(True), files=1066,
                          first=dict(run), warm=[dict(run) for _ in range(3)])
                     for mode in MODES]

    def test_incomplete_or_incompatible_runs(self):
        from benchmarks.check_clean import summarize
        for rows in (self.rows[:2], self.rows + self.rows[:1],
                     [dict(self.rows[0], corpus="changed"), *self.rows[1:]],
                     [dict(self.rows[0], warm=[]), *self.rows[1:]]):
            with self.assertRaises(ValueError):
                summarize(rows)

    def test_single_alert_spike_counts_and_timing_is_optional(self):
        from benchmarks.check_clean import regressions, summarize
        reference = summarize(self.rows)
        self.rows[0]["warm"][1]["alerts"] = 3
        self.rows[1]["warm"][0]["seconds"] = 1.5
        self.rows[1]["warm"][1]["seconds"] = 1.5
        actual = summarize(self.rows)
        self.assertEqual(len(list(regressions(reference, actual))), 1)
        self.assertEqual(len(list(regressions(reference, actual, 25))), 2)
        self.assertEqual(len(list(regressions(reference, actual, 50))), 1)


class StandTests(unittest.TestCase):
    def test_only_group_sizes_and_context_flags_survive(self):
        import json
        import tempfile
        from pathlib import Path
        from benchmarks.stand_clean import layout, synthetic_files

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            row = dict(FilePath="PRIVATE_PATH", RuleName="PRIVATE_RULE",
                       Matched_Line="PRIVATE_LINE", Matched_Substring="PRIVATE_VALUE")
            (root / "report.json").write_text(
                json.dumps(row) + "\n" + json.dumps(dict(row, Matched_Line=None)))
            reports, groups = layout(root)
            self.assertEqual((reports, groups), (1, [[True, False]]))
            paths = synthetic_files(groups, root)
            self.assertEqual(len(paths), 1)
            text = Path(paths[0]).read_text()
            self.assertNotIn("PRIVATE", text)
            self.assertEqual(text.splitlines(), ["Inventory row 1: 1 notebooks", "[no context]"])
