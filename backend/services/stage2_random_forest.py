"""
Stage 2 — Attack Classifier (Pure Numpy implementation due to system restrictions).

Uses a NumPy nearest centroid classifier. The module filename is retained
for compatibility with existing deployments.
"""

import logging
import numpy as np
from pathlib import Path
import joblib

logger = logging.getLogger("ainids.ml.stage2")

MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "models"
MODEL_PATH = MODELS_DIR / "stage2_random_forest.joblib"
ENCODER_PATH = MODELS_DIR / "label_encoder.joblib"


class NumpyLabelEncoder:
    """Pure numpy alternative to sklearn.preprocessing.LabelEncoder."""
    def fit_transform(self, y: np.ndarray) -> np.ndarray:
        self.classes_, y_enc = np.unique(y, return_inverse=True)
        return y_enc

    def inverse_transform(self, y_enc: np.ndarray) -> np.ndarray:
        return self.classes_[y_enc]


class NumpyCentroidClassifier:
    """Pure NumPy nearest centroid classifier."""
    def fit(self, X: np.ndarray, y: np.ndarray):
        self.classes_ = np.unique(y)
        self.centroids_ = np.zeros((len(self.classes_), X.shape[1]))
        for i, c in enumerate(self.classes_):
            self.centroids_[i] = X[y == c].mean(axis=0)
        return self

    def predict(self, X: np.ndarray) -> np.ndarray:
        dists = np.linalg.norm(X[:, np.newaxis] - self.centroids_, axis=2)
        return self.classes_[np.argmin(dists, axis=1)]

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        dists = np.linalg.norm(X[:, np.newaxis] - self.centroids_, axis=2)
        dists = np.where(dists == 0, 1e-10, dists)
        inv_dists = 1.0 / dists
        return inv_dists / inv_dists.sum(axis=1, keepdims=True)


def train(X_train: np.ndarray, y_multiclass: np.ndarray, X_eval=None, y_eval=None) -> dict:
    """
    Train pure numpy classifier.
    """
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    le = NumpyLabelEncoder()
    y_enc = le.fit_transform(y_multiclass)
    joblib.dump(le, ENCODER_PATH)

    logger.info(f"Stage 2: training pure numpy classifier on {len(X_train)} samples, {len(le.classes_)} classes...")

    model = NumpyCentroidClassifier()
    model.fit(X_train, y_enc)

    X_eval = X_train if X_eval is None else X_eval
    y_eval = y_multiclass if y_eval is None else y_eval
    lookup = {label: i for i, label in enumerate(le.classes_)}
    y_true = np.array([lookup[label] for label in y_eval])
    y_pred = model.predict(X_eval)
    acc = np.mean(y_pred == y_true)
    
    # Calculate simple macro F1
    f1s = []
    for c in le.classes_:
        c_idx = np.where(le.classes_ == c)[0][0]
        tp = np.sum((y_pred == c_idx) & (y_true == c_idx))
        fp = np.sum((y_pred == c_idx) & (y_true != c_idx))
        fn = np.sum((y_pred != c_idx) & (y_true == c_idx))
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0
        f1s.append(2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0)
    
    macro_f1 = np.mean(f1s)

    metrics = {
        "accuracy": round(float(acc), 4),
        "macro_f1": round(float(macro_f1), 4),
        "weighted_f1": round(float(np.average(f1s, weights=[np.sum(y_true == i) for i in range(len(le.classes_))])), 4),
        "n_classes": len(le.classes_),
        "classes": list(le.classes_),
        "n_estimators": 1,
        "training_samples": len(X_train),
        "validation_samples": len(X_eval),
        "per_class_f1": {c: round(float(f), 4) for c, f in zip(le.classes_, f1s)},
        "feature_importances_top10": [],
    }

    joblib.dump(model, MODEL_PATH)
    logger.info(f"Stage 2 saved → {MODEL_PATH} | Acc={acc:.4f} | MacroF1={macro_f1:.4f}")
    return metrics


def load_model() -> tuple:
    if MODEL_PATH.exists() and ENCODER_PATH.exists():
        model = joblib.load(MODEL_PATH)
        le = joblib.load(ENCODER_PATH)
        return model, le
    logger.warning("Stage 2 model not found. Run train_models.py first.")
    return None, None


def predict(
    model: NumpyCentroidClassifier,
    le: NumpyLabelEncoder,
    X: np.ndarray
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    probas = model.predict_proba(X)
    pred_idx = np.argmax(probas, axis=1)
    confidence = probas[np.arange(len(X)), pred_idx]
    labels = le.inverse_transform(pred_idx)
    return labels, confidence, probas
