import unittest

from benchmarks.report_cases import cases, render


class ReportControls(unittest.TestCase):
    def test_masking_and_public_values(self):
        for field, marker, sensitive, hit in cases():
            original = hit.to_dict(mask_secret=False)
            for channel in ("plain", "rich", "json"):
                with self.subTest(field=field, marker=marker, sensitive=sensitive, channel=channel):
                    masked = render(hit, channel)
                    self.assertIn("before-", masked)
                    self.assertIn("-after", masked)
                    self.assertEqual(marker in masked, not sensitive)
                    self.assertIn(marker, render(hit, channel, show=True))
                    self.assertEqual(hit.to_dict(mask_secret=False), original)
