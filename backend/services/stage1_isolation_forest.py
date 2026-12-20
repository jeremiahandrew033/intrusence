"""
Stage 1 — Isolation Forest Anomaly Detector (pure numpy, no sklearn required).

Trained on benign traffic only (unsupervised).
Outputs a continuous anomaly score in [0, 100] where higher = more anomalous.
"""

import logging
import numpy as np
from pathlib import Path
import joblib
from backend.services.model_integrity import load_verified

logger = logging.getLogger("intrusence.ml.stage1")

MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "models"
MODEL_PATH = MODELS_DIR / "stage1_isolation_forest.joblib"

# Expected average path length in a random tree
def _c(n: int) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    h = np.log(n - 1) + 0.5772156649  # Euler-Mascheroni
    return 2.0 * h - 2.0 * (n - 1) / n


class _ITree:
    """A single isolation tree node (numpy only)."""
    __slots__ = ["left", "right", "split_feature", "split_value", "size", "is_leaf"]

    def __init__(self):
        self.left = self.right = None
        self.split_feature = self.split_value = None
        self.size = 0
        self.is_leaf = False


def _build_tree(X: np.ndarray, max_depth: int, depth: int = 0) -> _ITree:
    node = _ITree()
    node.size = len(X)
    if depth >= max_depth or len(X) <= 1:
        node.is_leaf = True
        return node
    # Random feature + random split between min and max
    varying = np.flatnonzero(np.max(X, axis=0) > np.min(X, axis=0))
    if not len(varying):
        node.is_leaf = True
        return node
    feat = int(np.random.choice(varying))
    col = X[:, feat]
    lo, hi = col.min(), col.max()
    split = np.random.uniform(lo, hi)
    node.split_feature = feat
    node.split_value = split
    left_mask = col < split
    node.left = _build_tree(X[left_mask], max_depth, depth + 1)
    node.right = _build_tree(X[~left_mask], max_depth, depth + 1)
    return node


def _path_length(x: np.ndarray, node: _ITree, depth: int) -> float:
    if node.is_leaf:
        return depth + _c(node.size)
    if x[node.split_feature] < node.split_value:
        return _path_length(x, node.left, depth + 1)
    return _path_length(x, node.right, depth + 1)


class NumpyIsolationForest:
    """Pure numpy Isolation Forest."""

    def __init__(self, n_estimators: int = 100, max_samples: int = 256, contamination: float = 0.05):
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.contamination = contamination
        self.trees: list[_ITree] = []
        self.max_depth = int(np.ceil(np.log2(max_samples)))
        self._threshold = 0.5  # anomaly score threshold (set after fit)
        self.sample_size_ = max_samples

    def fit(self, X: np.ndarray) -> "NumpyIsolationForest":
        if len(X) < 2:
            raise ValueError("At least two benign samples are required")
        n = min(self.max_samples, len(X))
        self.sample_size_ = n
        self.trees = []
        for _ in range(self.n_estimators):
            idx = np.random.choice(len(X), n, replace=False)
            self.trees.append(_build_tree(X[idx], self.max_depth))
        # Calibrate threshold using contamination
        scores = self._raw_scores(X)
        self._threshold = np.percentile(scores, (1 - self.contamination) * 100)
        return self

    def _raw_scores(self, X: np.ndarray) -> np.ndarray:
        # Use the training subsample size for every prediction batch.
        c_n = _c(getattr(self, "sample_size_", self.max_samples))
        scores = np.zeros(len(X))
        for i, x in enumerate(X):
            avg_path = np.mean([_path_length(x, t, 0) for t in self.trees])
            scores[i] = 2 ** (-avg_path / c_n) if c_n > 0 else 0.5
        return scores  # higher = more anomalous

    def decision_function(self, X: np.ndarray) -> np.ndarray:
        """Returns score where higher = MORE NORMAL (sklearn-compatible convention)."""
        return self._threshold - self._raw_scores(X)

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Returns 1 = inlier (normal), -1 = outlier (anomaly)."""
        scores = self._raw_scores(X)
        return np.where(scores > self._threshold, -1, 1)


def train(X_train: np.ndarray, y_binary: np.ndarray, X_eval=None, y_eval=None) -> dict:
    """
    Train Isolation Forest on benign samples only.
    Args:
        X_train: feature matrix (all classes)
        y_binary: 0 = benign, 1 = malicious
    Returns:
        metrics dict
    """
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    X_benign = X_train[y_binary == 0]
    logger.info(f"Stage 1: training IF on {len(X_benign)} benign samples (pure numpy)...")

    model = NumpyIsolationForest(
        n_estimators=100,
        max_samples=min(256, len(X_benign)),
        contamination=0.05,
    )
    model.fit(X_benign)

    # Evaluate
    X_eval = X_train if X_eval is None else X_eval
    y_binary = y_binary if y_eval is None else y_eval
    preds = model.predict(X_eval)
    pred_binary = np.where(preds == -1, 1, 0)

    tp = int(np.sum((pred_binary == 1) & (y_binary == 1)))
    fp = int(np.sum((pred_binary == 1) & (y_binary == 0)))
    fn = int(np.sum((pred_binary == 0) & (y_binary == 1)))
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    metrics = {
        "precision_anomaly": round(precision, 4),
        "recall_anomaly": round(recall, 4),
        "f1_anomaly": round(f1, 4),
        "contamination": 0.05,
        "n_estimators": 100,
        "training_samples": len(X_benign),
        "evaluation_samples": len(X_eval),
    }

    joblib.dump(model, MODEL_PATH)
    logger.info(f"Stage 1 saved → {MODEL_PATH} | Precision={precision:.3f} Recall={recall:.3f}")
    return metrics


def load_model() -> "NumpyIsolationForest | None":
    if MODEL_PATH.exists():
        return load_verified(MODEL_PATH)[0]
    logger.warning("Stage 1 model not found. Run train_models.py first.")
    return None


def predict_anomaly_score(model: "NumpyIsolationForest", X: np.ndarray) -> np.ndarray:
    """Return anomaly score in [0, 100] (100 = most anomalous)."""
    raw = model._raw_scores(X)  # higher raw = more anomalous
    normalized = np.clip(raw * 100, 0, 100)
    return normalized.astype(float)


def is_anomaly(model: "NumpyIsolationForest", X: np.ndarray) -> np.ndarray:
    return model.predict(X) == -1
