from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY_ROOT / "detection"))

from calibrate_alerts import _validate_sample, evaluate_thresholds, load_samples


class AlertCalibrationTests(unittest.TestCase):
    def test_threshold_report_counts_false_positives_and_misses(self):
        samples = [
            (False, {"protocol": "HTTPS", "packets": 2, "bytes": 1200}, 0.9),
            (True, {"protocol": "DNS", "dns_qlen": 80, "dns_entropy": 4.1}, 0.0),
        ]

        results = evaluate_thresholds(samples, [0.3, 0.4, 0.55])

        self.assertEqual(
            [(row["true_positive"], row["false_positive"], row["false_negative"]) for row in results],
            [(1, 1, 0), (1, 0, 0), (0, 0, 1)],
        )
        self.assertEqual(results[1]["precision"], 1.0)
        self.assertEqual(results[1]["recall"], 1.0)

    def test_sample_validation_rejects_bad_label_and_ml_score(self):
        with self.assertRaisesRegex(ValueError, "label must be"):
            _validate_sample({"label": [], "flow": {}}, 1)
        with self.assertRaisesRegex(ValueError, "ml_score must be"):
            _validate_sample({"label": "benign", "flow": {}, "ml_score": 2}, 2)

    def test_loads_labeled_jsonl_for_a_local_calibration_run(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "samples.jsonl"
            path.write_text(
                '{"label":"benign","flow":{"protocol":"HTTPS"}}\n'
                '{"label":"covert","flow":{"protocol":"DNS"},"ml_score":0.7}\n',
                encoding="utf-8",
            )

            samples = load_samples(path)

        self.assertEqual(len(samples), 2)
        self.assertEqual(samples[0][0], False)
        self.assertEqual(samples[1][0], True)
        self.assertEqual(samples[1][2], 0.7)


if __name__ == "__main__":
    unittest.main()
