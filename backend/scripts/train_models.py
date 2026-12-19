"""
Model Training Script — trains Stage 1 (Isolation Forest) and Stage 2 (Nearest Centroid).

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

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("ainids.train")

SYNTHETIC_CSV = Path(__file__).resolve().parent.parent.parent / "datasets" / "demo" / "synthetic_cicids2017.csv"


def main():
    parser = argparse.ArgumentParser(description="Train AI-NIDS ML models.")
    parser.add_argument("--csv", type=str, default=None, help="Path to CIC-IDS2017 CSV dataset.")
    args = parser.parse_args()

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

    # ── Load & preprocess ────────────────────────────────────────────────────
    from backend.services.ml_pipeline import (
        load_dataset, get_X_y, build_scaler, save_scaler, FEATURE_COLS
    )

    logger.info(f"Loading dataset: {csv_path}")
    df = load_dataset(csv_path)

    X, y_binary, y_multiclass = get_X_y(df)

    # Split within each class before fitting preprocessing or models.
    import numpy as np
    np.random.seed(42)
    rng = np.random.default_rng(42)
    train_indices, test_indices = [], []
    for label in np.unique(y_multiclass):
        indices = np.flatnonzero(y_multiclass == label)
        if len(indices) < 2:
            raise ValueError(f"Class {label!r} needs at least two samples for a holdout split")
        rng.shuffle(indices)
        n_test = min(len(indices) - 1, max(1, round(len(indices) * 0.2)))
        test_indices.extend(indices[:n_test])
        train_indices.extend(indices[n_test:])
    train_indices = np.array(train_indices)
    test_indices = np.array(test_indices)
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

    # ── Stage 2: Nearest Centroid ───────────────────────────────────────────────
    logger.info("=" * 60)
    logger.info("STAGE 2 — Nearest Centroid (Attack Classification)")
    logger.info("=" * 60)
    from backend.services import stage2_random_forest as s2
    s2_metrics = s2.train(X_train, y_multiclass[train_indices], X_test, y_multiclass[test_indices])
    logger.info(f"Stage 2 metrics (accuracy={s2_metrics['accuracy']}, macro_f1={s2_metrics['macro_f1']})")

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
            name="Nearest Centroid Classifier",
            version="v1.0",
            algorithm="NearestCentroid",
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
    logger.info(f"  Stage 1 AUROC: {s1_metrics.get('auroc', 'N/A')}")
    logger.info(f"  Stage 2 Accuracy: {s2_metrics.get('accuracy', 'N/A')}")
    logger.info(f"  Stage 2 Macro F1: {s2_metrics.get('macro_f1', 'N/A')}")
    logger.info("Models saved to: models/")


if __name__ == "__main__":
    main()
