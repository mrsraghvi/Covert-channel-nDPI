from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY_ROOT / "detection"))
sys.path.insert(0, str(REPOSITORY_ROOT / "backend"))
sys.path.insert(0, str(REPOSITORY_ROOT / "backend" / "tests"))

from app.pcap_replay import parse_pcap
from calibrate_alerts import evaluate_thresholds
from feature_extractor import extract_features
from generate_calibration_capture import build_labeled_capture
from statistical_detector import StatisticalDetector


class CalibrationCaptureTests(unittest.TestCase):
    def test_offline_capture_reaches_expected_smoke_metrics(self):
        capture, samples = build_labeled_capture()
        flows, skipped_packets = parse_pcap(capture)
        labeled_flows = [
            (sample["label"] == "covert", sample["flow"], 0.0)
            for sample in samples
        ]

        self.assertEqual(len(flows), 8)
        self.assertEqual(skipped_packets, 0)
        self.assertEqual(len(labeled_flows), len(flows))
        benign_dns = next(
            sample for sample in samples
            if sample["label"] == "benign" and sample["flow"]["protocol"] == "DNS"
        )
        self.assertEqual(benign_dns["flow"]["dns_qps"], 0.0)
        self.assertEqual(StatisticalDetector().evaluate(
            extract_features(benign_dns["flow"])
        ).score, 0.0)

        [low_threshold_result] = evaluate_thresholds(labeled_flows, [0.30])
        self.assertEqual(low_threshold_result["true_positive"], 4)
        self.assertEqual(low_threshold_result["false_positive"], 0)
        self.assertEqual(low_threshold_result["true_negative"], 4)
        self.assertEqual(low_threshold_result["false_negative"], 0)

        [result] = evaluate_thresholds(labeled_flows, [0.40])
        self.assertEqual(result["true_positive"], 4)
        self.assertEqual(result["false_positive"], 0)
        self.assertEqual(result["true_negative"], 4)
        self.assertEqual(result["false_negative"], 0)


if __name__ == "__main__":
    unittest.main()
