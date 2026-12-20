"""Paired Stage 1 benchmark; does not change any existing models or database.

Examples:
    python -m backend.scripts.compare_stage1
    python -m backend.scripts.compare_stage1 --csv datasets/my_flows.csv

Runs the archived legacy NumPy detector and the sklearn replacement against
the *same* deterministic train/test split and preprocessing. Prints holdout
precision, recall and F1 for both, plus deltas.
"""
import argparse
import json
import logging
import tempfile
from pathlib import Path

import numpy as np


def paired_comparison(X_train, y_train, X_test, y_test):
    from backend.benchmarks.legacy_stage1 import LegacyNumpyIsolationForest
    from backend.services import stage1_isolation_forest as stage1

    benign = X_train[y_train == 0]
    np.random.seed(42)
    old = LegacyNumpyIsolationForest(
        n_estimators=100, max_samples=min(256, len(benign)),
        contamination=0.05,
    ).fit(benign)
    legacy_predicted = (old.predict(X_test) == -1).astype(int)

    def metrics(predictions):
        tp = int(np.sum((predictions == 1) & (y_test == 1)))
        fp = int(np.sum((predictions == 1) & (y_test == 0)))
        fn = int(np.sum((predictions == 0) & (y_test == 1)))
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "tp": tp, "fp": fp, "fn": fn,
        }

    prior_dir, prior_path = stage1.MODELS_DIR, stage1.MODEL_PATH
    try:
        with tempfile.TemporaryDirectory(prefix="intrusence-stage1-compare-") as folder:
            stage1.MODELS_DIR = Path(folder)
            stage1.MODEL_PATH = Path(folder) / "stage1_isolation_forest.joblib"
            stage1.train(X_train, y_train, X_test, y_test)
            # Load only the trusted artifact created in this disposable directory.
            from backend.services.model_integrity import write_manifest
            write_manifest(Path(folder))
            model = stage1.load_model()
            if model is None:
                raise RuntimeError("Newly trained Stage 1 model could not be verified")
            after_counts = metrics(stage1.is_anomaly(model, X_test).astype(int))
    finally:
        stage1.MODELS_DIR, stage1.MODEL_PATH = prior_dir, prior_path

    before = metrics(legacy_predicted)
    return {
        "before": before,
        "after": after_counts,
        "delta": {
            key: round(after_counts[key] - before[key], 4)
            for key in ("precision", "recall", "f1")
        },
        "holdout_samples": len(X_test),
        "note": "Paired holdout benchmark on the same data/split. Not live detection performance.",
    }


def main():
    parser = argparse.ArgumentParser(description="Compare original NumPy Stage 1 with sklearn Stage 1")
    parser.add_argument("--csv", type=Path, default=None, help="Optional labelled CIC-IDS2017 CSV")
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING)

    from backend.services.ml_pipeline import load_dataset, get_X_y, build_scaler
    from backend.scripts.train_models import SYNTHETIC_CSV, split_indices

    if args.csv is not None:
        if not args.csv.is_file():
            parser.error("CSV does not exist: " + str(args.csv))
        data = load_dataset(args.csv)
        dataset = str(args.csv)
    elif SYNTHETIC_CSV.is_file():
        data = load_dataset(SYNTHETIC_CSV)
        dataset = str(SYNTHETIC_CSV)
    else:
        from backend.scripts.generate_synthetic_dataset import generate_dataset
        data = generate_dataset()  # in-memory demo data; do not touch datasets/
        dataset = "generated synthetic data (in-memory)"

    X, y_binary, labels = get_X_y(data)
    train_indices, test_indices = split_indices(labels)
    scaler = build_scaler(X[train_indices])
    X_train = scaler.transform(X[train_indices])
    X_test = scaler.transform(X[test_indices])
    result = paired_comparison(X_train, y_binary[train_indices],
                               X_test, y_binary[test_indices])
    result["dataset"] = dataset
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
