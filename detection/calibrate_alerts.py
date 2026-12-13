"""Compare alert thresholds against locally labelled flow samples.

Each JSONL row must contain ``label`` ("benign" or "covert") and ``flow``.
An optional ``ml_score`` supplies a score from a separately frozen model;
without it, this evaluates the statistical detector contribution only.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

from alert_manager import AlertManager
from feature_extractor import extract_features
from statistical_detector import StatisticalDetector


DEFAULT_THRESHOLDS = (0.30, 0.35, 0.40, 0.45, 0.50, 0.60, 0.70, 0.80)


def _validate_sample(sample: Any, line_number: int) -> tuple[bool, dict[str, Any], float]:
    label = sample.get("label") if isinstance(sample, dict) else None
    if not isinstance(label, str) or label not in {"benign", "covert"}:
        raise ValueError(f"line {line_number}: label must be 'benign' or 'covert'")
    flow = sample.get("flow")
    if not isinstance(flow, dict):
        raise ValueError(f"line {line_number}: flow must be a JSON object")

    ml_score = sample.get("ml_score", 0.0)
    if isinstance(ml_score, bool) or not isinstance(ml_score, (int, float)):
        raise ValueError(f"line {line_number}: ml_score must be a number from 0 to 1")
    ml_score = float(ml_score)
    if not math.isfinite(ml_score) or not 0.0 <= ml_score <= 1.0:
        raise ValueError(f"line {line_number}: ml_score must be a finite number from 0 to 1")
    return label == "covert", flow, ml_score


def load_samples(path: Path) -> list[tuple[bool, dict[str, Any], float]]:
    samples = []
    with path.open(encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"line {line_number}: invalid JSON") from exc
            samples.append(_validate_sample(row, line_number))
    if not samples:
        raise ValueError("the labeled sample file is empty")
    return samples


def evaluate_thresholds(
    samples: list[tuple[bool, dict[str, Any], float]],
    thresholds: tuple[float, ...] | list[float],
) -> list[dict[str, int | float]]:
    detector = StatisticalDetector()
    manager = AlertManager()
    labels_and_scores = []
    for label, flow, ml_score in samples:
        stat_result = detector.evaluate(extract_features(flow))
        score = manager.combine(stat_result.score, ml_score)
        labels_and_scores.append((label, score))

    results = []
    for threshold in thresholds:
        if not math.isfinite(threshold) or not 0.0 <= threshold <= 1.0:
            raise ValueError("thresholds must be finite values from 0 to 1")
        true_positive = sum(label and score >= threshold for label, score in labels_and_scores)
        false_positive = sum(not label and score >= threshold for label, score in labels_and_scores)
        false_negative = sum(label and score < threshold for label, score in labels_and_scores)
        true_negative = sum(not label and score < threshold for label, score in labels_and_scores)
        precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0.0
        recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        results.append({
            "threshold": threshold,
            "true_positive": true_positive,
            "false_positive": false_positive,
            "true_negative": true_negative,
            "false_negative": false_negative,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        })
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path, help="JSONL file of locally labelled flow records")
    parser.add_argument(
        "--thresholds",
        default=",".join(str(value) for value in DEFAULT_THRESHOLDS),
        help="comma-separated threshold values from 0 to 1",
    )
    args = parser.parse_args()

    try:
        thresholds = tuple(float(value) for value in args.thresholds.split(","))
        samples = load_samples(args.samples)
        results = evaluate_thresholds(samples, thresholds)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    print(json.dumps({
        "sample_count": len(samples),
        "covert_samples": sum(label for label, _, _ in samples),
        "benign_samples": sum(not label for label, _, _ in samples),
        "scoring_note": "ml_score defaults to 0; use precomputed scores from a frozen model to evaluate the combined score.",
        "threshold_results": results,
    }, indent=2))


if __name__ == "__main__":
    main()
