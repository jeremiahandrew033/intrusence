"""
Model Training Script — trains Stage 1 (Isolation Forest) and Stage 2 (Random Forest or Nearest Centroid).

Usage:
    python -m backend.scripts.train_models [--csv PATH]

If --csv is not provided, uses the synthetic dataset. If the synthetic
dataset doesn't exist, it is generated automatically first.
"""

import sys
import argparse
import logging
from pathlib import Path
from datetime import datetime, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

logger = logging.getLogger("intrusence.train")

SYNTHETIC_CSV = Path(__file__).resolve().parent.parent.parent / "datasets" / "demo" / "synthetic_cicids2017.csv"


def split_indices(labels):
    """Shared deterministic per-class 80/20 split for training and replay."""
    import numpy as np
    rng = np.random.default_rng(42)
    train_indices, test_indices = [], []
    for label in np.unique(labels):
        indices = np.flatnonzero(labels == label)
        if len(indices) < 2:
            raise ValueError(f"Class {label!r} needs at least two samples for a holdout split")
        rng.shuffle(indices)
        n_test = min(len(indices) - 1, max(1, round(len(indices) * 0.2)))
        test_indices.extend(indices[:n_test])
        train_indices.extend(indices[n_test:])
    train_indices = np.array(train_indices)
    test_indices = np.array(test_indices)
    return train_indices, test_indices


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
    parser = argparse.ArgumentParser(description="Train Intrusence ML models.")
    parser.add_argument("--csv", type=str, default=None, help="Path to CIC-IDS2017 CSV dataset.")
    parser.add_argument("--classifier", choices=["random-forest", "centroid"], default="random-forest",
                        help="Stage 2 classifier. Use centroid if scikit-learn cannot load.")
    parser.add_argument("--dataset-label", choices=("synthetic", "cicids2017"),
                        help="Required with --csv; accurately identifies evaluation provenance.")
    parser.add_argument("--min-class-count", type=int, default=10,
                        help="Exclude classes with fewer than N rows before splitting (default 10).")
    args = parser.parse_args()
    if args.csv and args.dataset_label is None:
        parser.error("--dataset-label synthetic|cicids2017 is required when --csv is set")
    if args.dataset_label == "cicids2017" and not args.csv:
        parser.error("Real CIC-IDS2017 evaluation requires an explicit --csv path")
    if args.min_class_count < 2:
        parser.error("--min-class-count must be at least 2")
    dataset_label = args.dataset_label or "synthetic"

    csv_path = Path(args.csv) if args.csv else SYNTHETIC_CSV

    # Auto-generate synthetic dataset if missing
    if args.csv and not csv_path.exists():
        parser.error(f"CSV file not found: {csv_path}")
    if not csv_path.exists():
        logger.info(f"Dataset not found at {csv_path}. Generating synthetic dataset...")
        from backend.scripts.generate_synthetic_dataset import generate_dataset
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        df_raw = generate_dataset()
        df_raw.to_csv(csv_path, index=False)
        logger.info(f"Synthetic dataset saved → {csv_path}")

    # Preserve previous Stage 1 holdout metrics before retraining overwrites
    # models/metrics.json. These are a historical reference, not a paired
    # experiment unless the old run used identical CSV, split and settings.
    import json
    prior_metrics_path = Path(__file__).resolve().parent.parent.parent / "models" / "metrics.json"
    baseline_stage1 = None
    if prior_metrics_path.is_file():
        try:
            saved_report = json.loads(prior_metrics_path.read_text(encoding="utf-8"))
            prior = saved_report.get("stage1", {})
            if all(key in prior for key in ("precision_anomaly", "recall_anomaly", "f1_anomaly")):
                baseline_stage1 = {
                    key: prior[key] for key in
                    ("precision_anomaly", "recall_anomaly", "f1_anomaly")
                }
        except (ValueError, OSError, TypeError):
            logger.warning("Unable to read prior Stage 1 metrics; proceeding without baseline.")

    # ── Load & preprocess ────────────────────────────────────────────────────
    from backend.services.ml_pipeline import (
        load_dataset, get_X_y, build_scaler, save_scaler, FEATURE_COLS,
        ATTACK_SEVERITY_MAP,
    )

    logger.info(f"Loading dataset: {csv_path}")
    df = load_dataset(csv_path)

    X, y_binary, y_multiclass = get_X_y(df)
    unknown = sorted(set(y_multiclass) - set(ATTACK_SEVERITY_MAP))
    if unknown:
        raise ValueError("Unsupported label(s): " + ", ".join(unknown) +
                         ". Use the CIC-IDS2017 importer to normalize supported labels.")
    from backend.services.evaluation import exclude_small_classes
    X, y_binary, y_multiclass, excluded_classes = exclude_small_classes(
        X, y_binary, y_multiclass, min_count=args.min_class_count
    )
    if excluded_classes:
        logger.warning("Excluded insufficiently represented classes (<%s rows): %s",
                       args.min_class_count, excluded_classes)

    # Split within each class before fitting preprocessing or models.
    import numpy as np
    np.random.seed(42)
    train_indices, test_indices = split_indices(y_multiclass)
    logger.info("Fitting scaler on training data only...")
    scaler = build_scaler(X[train_indices])
    X_train = scaler.transform(X[train_indices])
    X_test = scaler.transform(X[test_indices])
    save_scaler(scaler)

    # ── Stage 1: Isolation Forest ────────────────────────────────────────────
    logger.info("=" * 60)
    logger.info("STAGE 1 — Isolation Forest (Anomaly Detection)")
    logger.info("=" * 60)
    from backend.services import stage1_isolation_forest as s1
    s1_metrics = s1.train(X_train, y_binary[train_indices], X_test, y_binary[test_indices])
    logger.info(f"Stage 1 metrics: {s1_metrics}")

    # Stage 2: attack classification
    logger.info("=" * 60)
    logger.info("STAGE 2 — %s (Attack Classification)", args.classifier)
    logger.info("=" * 60)
    from backend.services import stage2_random_forest as s2
    s2_metrics = s2.train(X_train, y_multiclass[train_indices], X_test, y_multiclass[test_indices],
                          classifier=args.classifier)
    logger.info(f"Stage 2 metrics (accuracy={s2_metrics['accuracy']}, macro_f1={s2_metrics['macro_f1']})")

    from backend.services.model_integrity import write_manifest
    write_manifest(s1.MODEL_PATH.parent)

    # Evaluate the actual inference path on the same held-out samples.
    import json
    from backend.services.evaluation import classification_metrics
    stage1 = s1.load_model()
    stage2, encoder = s2.load_model()
    labels, _, _ = s2.predict(stage2, encoder, X_test)
    # Stage 1 scores all flows; Stage 2 independently assigns their labels.
    heldout = classification_metrics(y_multiclass[test_indices], labels, sorted(set(y_multiclass)))
    s2_metrics["per_class"] = heldout["per_class"]
    s2_metrics["benign_false_positive_rate"] = heldout["benign_false_positive_rate"]
    benign_test = y_binary[test_indices] == 0
    flagged = s1.is_anomaly(stage1, X_test)
    s1_metrics["benign_false_positive_rate"] = (
        round(float(flagged[benign_test].mean()), 4) if benign_test.any() else None
    )
    report = {
        "dataset_label": dataset_label,
        "dataset_file": csv_path.name,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "excluded_classes": excluded_classes,
        "train_samples": int(len(train_indices)),
        "test_samples": int(len(test_indices)),
        "minimum_class_count": args.min_class_count,
        "split": {"method": "stratified", "seed": 42, "test_fraction": 0.2},
        "stage1": s1_metrics, "stage2": s2_metrics,
        "stage1_comparison": {
            "before": baseline_stage1,
            "after": {key: s1_metrics[key] for key in
                      ("precision_anomaly", "recall_anomaly", "f1_anomaly")},
            "before_source": "previous models/metrics.json" if baseline_stage1 else None,
            "same_holdout_verified": False,
            "note": ("Historical before metrics are not independently paired to "
                     "the exact same dataset and holdout. Compare only if you "
                     "used the original CSV and deterministic split.")
        },
        "stage1_anomalies_flagged": int(flagged.sum()),
        "pipeline": heldout,
    }
    metrics_path = Path(__file__).resolve().parent.parent.parent / "models" / "metrics.json"
    metrics_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    # File-based model metadata avoids altering the existing database schema.
    # Both files are gitignored and generated only when explicitly training.
    metadata_path = metrics_path.parent / "model_metadata.json"
    metadata_path.write_text(json.dumps({
        "dataset_label": dataset_label,
        "dataset_file": csv_path.name,
        "evaluated_at": report["evaluated_at"],
        "classes": list(sorted(set(y_multiclass))),
        "excluded_classes": excluded_classes,
        "algorithms": {"stage1": s1_metrics["algorithm"], "stage2": s2_metrics["algorithm"]},
        "split": report["split"],
    }, indent=2), encoding="utf-8")
    logger.info("Pipeline holdout accuracy=%s macro F1=%s",
                report["pipeline"]["accuracy"], report["pipeline"]["macro_f1"])

    # ── Persist metrics to DB ────────────────────────────────────────────────
    try:
        from dotenv import load_dotenv
        load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env")

        from backend.config.settings import get_settings
        from backend.db import session as db_session
        from backend.db.models import MLModel

        settings = get_settings()
        db_session.init_db(settings.DATABASE_URL)
        db = db_session.SessionLocal()

        now = datetime.now(timezone.utc)

        # Deactivate old models
        db.query(MLModel).update({"is_active": False})

        db.add(MLModel(
            name="Isolation Forest",
            version="v1.0",
            algorithm="IsolationForest",
            accuracy=None,
            precision=s1_metrics.get("precision_anomaly"),
            recall=s1_metrics.get("recall_anomaly"),
            f1_score=s1_metrics.get("f1_anomaly"),
            macro_f1=None,
            trained_at=now,
            is_active=True,
        ))
        db.add(MLModel(
            name=f"{s2_metrics['algorithm']} Classifier",
            version="v1.0",
            algorithm=s2_metrics["algorithm"],
            accuracy=s2_metrics.get("accuracy"),
            precision=None,
            recall=None,
            f1_score=s2_metrics.get("weighted_f1"),
            macro_f1=s2_metrics.get("macro_f1"),
            trained_at=now,
            is_active=True,
        ))
        db.commit()
        db.close()
        logger.info("Model metadata saved to database.")
    except Exception as e:
        logger.warning(f"Could not save model metadata to DB: {e}")

    logger.info("=" * 60)
    logger.info("Training complete.")
    logger.info("  Stage 1 F1: %s", s1_metrics.get("f1_anomaly"))
    logger.info(f"  Stage 2 Accuracy: {s2_metrics.get('accuracy', 'N/A')}")
    logger.info(f"  Stage 2 Macro F1: {s2_metrics.get('macro_f1', 'N/A')}")
    if baseline_stage1:
        logger.info("Previous Stage 1 holdout (stored historical metrics): P=%s R=%s F1=%s",
                    baseline_stage1["precision_anomaly"], baseline_stage1["recall_anomaly"],
                    baseline_stage1["f1_anomaly"])
    else:
        logger.info("Previous Stage 1 metrics unavailable; no baseline will be invented.")
    logger.info("New sklearn Stage 1 holdout: P=%s R=%s F1=%s",
                s1_metrics["precision_anomaly"], s1_metrics["recall_anomaly"],
                s1_metrics["f1_anomaly"])
    logger.info("Models saved to: models/")


if __name__ == "__main__":
    main()
