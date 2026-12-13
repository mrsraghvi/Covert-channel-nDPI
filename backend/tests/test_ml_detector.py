from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from app.engine import MLDetector
from feature_extractor import FlowFeatures


def sample_features(value: float) -> FlowFeatures:
    return FlowFeatures(
        iat_mean=value,
        iat_variance=value * 2,
        iat_cv=value / 10,
        packets=int(value * 10),
        bytes=int(value * 100),
        duration_ms=int(value * 1000),
        payload_entropy=value / 2,
        dns_qps=value / 3,
    )


class MLDetectorPersistenceTests(unittest.TestCase):
    def test_fitted_model_and_training_window_survive_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            model_path = Path(directory) / "model.joblib"
            detector = MLDetector(
                min_train_samples=5,
                refit_every=100,
                contamination=0.1,
                model_path=model_path,
            )
            self.addCleanup(detector.close)
            for value in range(1, 6):
                detector.score(sample_features(float(value)))
            detector.wait_for_fit(timeout=30)

            self.assertTrue(model_path.is_file())
            self.assertTrue(detector.is_fitted)

            restored = MLDetector(model_path=model_path)
            self.addCleanup(restored.close)
            self.assertTrue(restored.is_fitted)
            self.assertEqual(list(restored.window), list(detector.window))
            self.assertEqual(restored.min_train_samples, 5)
            self.assertEqual(restored.refit_every, 100)
            self.assertEqual(restored.contamination, 0.1)
            self.assertEqual(
                restored.score(sample_features(6.0)),
                detector.score(sample_features(6.0)),
            )

    def test_missing_model_starts_with_an_untrained_detector(self):
        with tempfile.TemporaryDirectory() as directory:
            detector = MLDetector(model_path=Path(directory) / "missing.joblib")
            self.addCleanup(detector.close)

        self.assertFalse(detector.is_fitted)
        self.assertIsNone(detector.model)
        self.assertEqual(len(detector.window), 0)

    def test_corrupt_model_is_reported_and_starts_fresh(self):
        with tempfile.TemporaryDirectory() as directory:
            model_path = Path(directory) / "corrupt.joblib"
            model_path.write_bytes(b"not a joblib model")

            with self.assertLogs("covertscope.ml_detector", level="ERROR"):
                detector = MLDetector(model_path=model_path)
            self.addCleanup(detector.close)

        self.assertFalse(detector.is_fitted)
        self.assertIsNone(detector.model)
        self.assertEqual(len(detector.window), 0)

    def test_scoring_returns_while_model_fit_runs_in_background(self):
        with tempfile.TemporaryDirectory() as directory:
            detector = MLDetector(
                min_train_samples=3,
                refit_every=100,
                model_path=Path(directory) / "model.joblib",
            )
            self.addCleanup(detector.close)
            fit_started = threading.Event()
            release_fit = threading.Event()
            original_fit = detector._fit_and_install

            def slow_fit(training_window):
                fit_started.set()
                if not release_fit.wait(timeout=5):
                    raise TimeoutError("test did not release background fit")
                original_fit(training_window)

            with patch.object(detector, "_fit_and_install", side_effect=slow_fit):
                detector.score(sample_features(1.0))
                detector.score(sample_features(2.0))
                started_at = time.monotonic()
                detector.score(sample_features(3.0))
                score_duration = time.monotonic() - started_at
                self.assertTrue(fit_started.wait(timeout=1))
                release_fit.set()

            self.assertLess(score_duration, 1)
            detector.wait_for_fit(timeout=30)
            self.assertTrue(detector.is_fitted)


if __name__ == "__main__":
    unittest.main()
