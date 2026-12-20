"""Stage 2 attack classification. Supports Random Forest and a NumPy fallback."""

import logging
from pathlib import Path

import joblib
from backend.services.model_integrity import load_verified
import numpy as np

from backend.services.ml_pipeline import FEATURE_COLS

logger = logging.getLogger("intrusence.ml.stage2")
MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "models"
MODEL_PATH = MODELS_DIR / "stage2_random_forest.joblib"
ENCODER_PATH = MODELS_DIR / "label_encoder.joblib"


class NumpyLabelEncoder:
    """Encode labels in a stable, sorted order."""
    def fit_transform(self, y):
        self.classes_, encoded = np.unique(y, return_inverse=True)
        return encoded

    def inverse_transform(self, encoded):
        return self.classes_[encoded]


class NumpyCentroidClassifier:
    """Fallback for environments unable to load scikit-learn."""
    def fit(self, X, y):
        self.classes_ = np.unique(y)
        self.centroids_ = np.array([X[y == c].mean(axis=0) for c in self.classes_])
        return self

    def predict_proba(self, X):
        distances = np.linalg.norm(X[:, np.newaxis] - self.centroids_, axis=2)
        inverse = 1.0 / np.maximum(distances, 1e-10)
        return inverse / inverse.sum(axis=1, keepdims=True)

    def predict(self, X):
        return self.classes_[np.argmax(self.predict_proba(X), axis=1)]


def train(X_train, y_multiclass, X_eval=None, y_eval=None, classifier="random-forest"):
    """Train and persist a classifier, evaluating on the supplied holdout."""
    if len(X_train) == 0 or len(X_train) != len(y_multiclass):
        raise ValueError("Training data must be nonempty and aligned")
    if (X_eval is None) != (y_eval is None):
        raise ValueError("Provide both evaluation features and labels")
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    encoder = NumpyLabelEncoder()
    encoded = encoder.fit_transform(y_multiclass)
    if classifier == "random-forest":
        from sklearn.ensemble import RandomForestClassifier
        model = RandomForestClassifier(
            n_estimators=200, class_weight="balanced_subsample",
            random_state=42, n_jobs=2,
        )
        algorithm = "RandomForest"
    elif classifier == "centroid":
        model = NumpyCentroidClassifier()
        algorithm = "NearestCentroid"
    else:
        raise ValueError(f"Unknown classifier: {classifier}")

    model.fit(X_train, encoded)
    X_eval = X_train if X_eval is None else X_eval
    y_eval = y_multiclass if y_eval is None else y_eval
    lookup = {label: i for i, label in enumerate(encoder.classes_)}
    try:
        truth = np.array([lookup[label] for label in y_eval])
    except KeyError as exc:
        raise ValueError(f"Unknown evaluation class: {exc.args[0]}") from exc
    if not len(truth) or len(X_eval) != len(truth):
        raise ValueError("Evaluation data must be nonempty and aligned")
    predicted = model.predict(X_eval)
    f1s = []
    for i in range(len(encoder.classes_)):
        tp = np.sum((predicted == i) & (truth == i))
        fp = np.sum((predicted == i) & (truth != i))
        fn = np.sum((predicted != i) & (truth == i))
        f1s.append(float(2 * tp / (2 * tp + fp + fn)) if 2 * tp + fp + fn else 0.0)
    importances = getattr(model, "feature_importances_", None)
    top = []
    if importances is not None and len(importances) == len(FEATURE_COLS):
        top = [{"feature": FEATURE_COLS[i], "importance": round(float(importances[i]), 5)}
               for i in np.argsort(importances)[::-1][:10]]
    metrics = {
        "algorithm": algorithm,
        "accuracy": round(float(np.mean(predicted == truth)), 4),
        "macro_f1": round(float(np.mean(f1s)), 4),
        "weighted_f1": round(float(np.average(f1s, weights=np.bincount(truth, minlength=len(f1s)))), 4),
        "n_classes": len(encoder.classes_), "classes": list(encoder.classes_),
        "training_samples": len(X_train), "validation_samples": len(X_eval),
        "evaluation_split": "holdout" if X_eval is not X_train else "training",
        "per_class_f1": {str(c): round(f, 4) for c, f in zip(encoder.classes_, f1s)},
        "feature_importances_top10": top,
    }
    joblib.dump(encoder, ENCODER_PATH)
    joblib.dump(model, MODEL_PATH)
    logger.info("Stage 2 %s saved, accuracy=%s macro F1=%s",
                algorithm, metrics["accuracy"], metrics["macro_f1"])
    return metrics


def load_model():
    if MODEL_PATH.exists() and ENCODER_PATH.exists():
        return load_verified(MODEL_PATH, ENCODER_PATH)
    logger.warning("Stage 2 model not found. Run train_models.py first.")
    return None, None


def predict(model, encoder, X):
    probabilities = model.predict_proba(X)
    # Columns correspond to model.classes_, which contains encoded label IDs.
    columns = np.argmax(probabilities, axis=1)
    encoded = model.classes_[columns]
    confidence = probabilities[np.arange(len(X)), columns]
    return encoder.inverse_transform(encoded), confidence, probabilities
