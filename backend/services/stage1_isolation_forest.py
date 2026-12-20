"""Stage 1 — scikit-learn Isolation Forest trained exclusively on benign flows.

Public API preserved: train, load_model, predict_anomaly_score, is_anomaly.

Score calibration:
  raw = -estimator.decision_function(X), so larger means more anomalous.
  low/high = 1st/99th percentiles of raw on the BENIGN training flows.
  score = clip(100 * (raw - low)/(high-low), 0, 100).
This is monotone, deterministic with random_state=42, and anchored to benign
training scores; it is NOT an estimated probability of attack. Values outside
the benign calibration band saturate at 0/100. The detector's -1/1 predictions
remain governed by the estimator's contamination threshold (5%), independent
of the visualization score.

Old NumpyIsolationForest joblib bundles are incompatible: retraining is required.
"""

import logging
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from backend.services.model_integrity import load_verified

logger = logging.getLogger("intrusence.ml.stage1")

MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "models"
MODEL_PATH = MODELS_DIR / "stage1_isolation_forest.joblib"

FORMAT_VERSION = "sklearn-isolation-forest-v1"
CONTAMINATION = 0.05
CALIBRATION_LOW_PERCENTILE = 1
CALIBRATION_HIGH_PERCENTILE = 99
RETRAIN_MESSAGE = (
    "Stage 1 model incompatible or unverified: retrain required. "
    "Back up models/, then run: python -m backend.scripts.train_models"
)


def validate_model(model) -> dict:
    """Validate persisted Stage 1 bundle before any inference."""
    if not isinstance(model, dict) or model.get("format") != FORMAT_VERSION:
        raise ValueError(RETRAIN_MESSAGE)
    estimator = model.get("estimator")
    if not isinstance(estimator, IsolationForest) or not hasattr(estimator, "offset_"):
        raise ValueError(RETRAIN_MESSAGE)
    try:
        low = float(model["calibration_low"])
        high = float(model["calibration_high"])
    except (KeyError, ValueError, TypeError):
        raise ValueError(RETRAIN_MESSAGE) from None
    if not np.isfinite(low) or not np.isfinite(high) or high <= low:
        raise ValueError(RETRAIN_MESSAGE)
    return model


def _binary_metrics(pred_binary, truth) -> dict:
    tp = int(np.sum((pred_binary == 1) & (truth == 1)))
    fp = int(np.sum((pred_binary == 1) & (truth == 0)))
    fn = int(np.sum((pred_binary == 0) & (truth == 1)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "precision_anomaly": round(precision, 4),
        "recall_anomaly": round(recall, 4),
        "f1_anomaly": round(f1, 4),
    }


def train(X_train: np.ndarray, y_binary: np.ndarray, X_eval=None, y_eval=None) -> dict:
    """Fit solely on benign samples; evaluate labels on a held-out split."""
    X_train = np.asarray(X_train, dtype=float)
    y_binary = np.asarray(y_binary)
    if X_train.ndim != 2 or not len(X_train) or len(X_train) != len(y_binary):
        raise ValueError("Training features and labels must be nonempty and aligned")
    if (X_eval is None) != (y_eval is None):
        raise ValueError("Both evaluation features and labels are required")

    benign = X_train[y_binary == 0]
    if len(benign) < 2:
        raise ValueError("At least two benign training rows are required")

    estimator = IsolationForest(
        n_estimators=100,
        max_samples=min(256, len(benign)),
        contamination=CONTAMINATION,
        random_state=42,
        n_jobs=2,
    )
    logger.info("Stage 1: fitting sklearn IsolationForest on %s benign flows", len(benign))
    estimator.fit(benign)

    # Negative sklearn decision_function is monotonically increasing in anomaly.
    benign_raw = -estimator.decision_function(benign)
    low, high = np.percentile(benign_raw, [CALIBRATION_LOW_PERCENTILE, CALIBRATION_HIGH_PERCENTILE])
    # Degenerate training distributions have no percentile range. Use a fixed
    # small positive span around the observed score to avoid division by zero.
    if not high > low:
        low = float(benign_raw[0] - 1e-6)
        high = float(benign_raw[0] + 1e-6)

    model = {
        "format": FORMAT_VERSION,
        "estimator": estimator,
        "calibration_low": float(low),
        "calibration_high": float(high),
        "calibration_percentiles": [CALIBRATION_LOW_PERCENTILE, CALIBRATION_HIGH_PERCENTILE],
    }

    evaluation_X = X_train if X_eval is None else np.asarray(X_eval, dtype=float)
    evaluation_y = y_binary if y_eval is None else np.asarray(y_eval)
    if evaluation_X.ndim != 2 or len(evaluation_X) != len(evaluation_y):
        raise ValueError("Evaluation features and labels must be aligned")
    predictions = is_anomaly(model, evaluation_X).astype(int)
    metrics = {
        **_binary_metrics(predictions, evaluation_y),
        "algorithm": "sklearn.ensemble.IsolationForest",
        "calibration": "benign decision_function (negative), p1-p99 min/max clipped",
        "contamination": CONTAMINATION,
        "n_estimators": estimator.n_estimators,
        "training_samples": len(benign),
        "evaluation_samples": len(evaluation_X),
    }

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    logger.info("Stage 1 saved: %s; precision=%s recall=%s F1=%s",
                MODEL_PATH, metrics["precision_anomaly"], metrics["recall_anomaly"], metrics["f1_anomaly"])
    return metrics


def load_model() -> dict | None:
    """Load a verified sklearn bundle, or return None with a retrain hint."""
    if not MODEL_PATH.is_file():
        logger.error(RETRAIN_MESSAGE)
        return None
    try:
        return validate_model(load_verified(MODEL_PATH)[0])
    except Exception as exc:
        logger.error("%s (%s)", RETRAIN_MESSAGE, type(exc).__name__)
        return None


def predict_anomaly_score(model: dict, X: np.ndarray) -> np.ndarray:
    """Return calibrated anomaly score [0,100]; larger = more anomalous."""
    model = validate_model(model)
    raw = -model["estimator"].decision_function(X)
    low = model["calibration_low"]
    high = model["calibration_high"]
    return np.clip(100.0 * (raw - low) / (high - low), 0.0, 100.0).astype(float)


def is_anomaly(model: dict, X: np.ndarray) -> np.ndarray:
    """Return booleans from sklearn's fitted contamination threshold."""
    model = validate_model(model)
    return model["estimator"].predict(X) == -1
