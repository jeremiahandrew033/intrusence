"""scikit-learn Stage 1 calibration, serialization and legacy-model checks."""
import joblib
import numpy as np
import pytest

from backend.services import stage1_isolation_forest as stage1
from backend.services.model_integrity import write_manifest


def test_sklearn_detector_calibration_monotonic_and_persisted(tmp_path, monkeypatch):
    monkeypatch.setattr(stage1, "MODELS_DIR", tmp_path)
    monkeypatch.setattr(stage1, "MODEL_PATH", tmp_path / "stage1_isolation_forest.joblib")
    rng = np.random.default_rng(7)
    benign = rng.normal(0, 1, size=(140, 6))
    malicious = rng.normal(6, 1, size=(35, 6))
    X_train = np.vstack((benign[:100], malicious[:25]))
    y_train = np.concatenate((np.zeros(100, dtype=int), np.ones(25, dtype=int)))
    X_eval = np.vstack((benign[100:], malicious[25:]))
    y_eval = np.concatenate((np.zeros(40, dtype=int), np.ones(10, dtype=int)))

    metrics = stage1.train(X_train, y_train, X_eval, y_eval)
    assert metrics["algorithm"] == "sklearn.ensemble.IsolationForest"
    assert metrics["evaluation_samples"] == 50
    assert all(0 <= metrics[key] <= 1 for key in
               ("precision_anomaly", "recall_anomaly", "f1_anomaly"))
    write_manifest(tmp_path)
    model = stage1.load_model()
    assert model is not None
    assert model["format"] == stage1.FORMAT_VERSION
    assert type(model["estimator"]).__module__.startswith("sklearn.")

    samples = np.vstack((X_eval, benign[0:10]))
    scores = stage1.predict_anomaly_score(model, samples)
    raw = -model["estimator"].decision_function(samples)
    assert scores.shape == (len(samples),)
    assert np.isfinite(scores).all()
    assert np.all((0 <= scores) & (scores <= 100))
    assert np.all(np.diff(scores[np.argsort(raw)]) >= -1e-10)
    assert np.array_equal(stage1.is_anomaly(model, samples),
                          model["estimator"].predict(samples) == -1)
    # Training calibrated p1 and p99 as exact numeric values.
    bounds = np.percentile(-model["estimator"].decision_function(benign[:100]), [1, 99])
    np.testing.assert_allclose([model["calibration_low"], model["calibration_high"]], bounds)


def test_old_or_tampered_model_reports_retrain_required(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(stage1, "MODEL_PATH", tmp_path / "stage1_isolation_forest.joblib")
    joblib.dump({"old_format": "NumpyIsolationForest"}, stage1.MODEL_PATH)
    write_manifest(tmp_path)
    assert stage1.load_model() is None
    assert "retrain required" in caplog.text
    with pytest.raises(ValueError, match="retrain required"):
        stage1.predict_anomaly_score({"legacy": True}, np.zeros((1, 2)))
    stage1.MODEL_PATH.write_bytes(b"not a trusted model")
    assert stage1.load_model() is None


def test_degenerate_benign_scores_have_finite_normalization(tmp_path, monkeypatch):
    monkeypatch.setattr(stage1, "MODELS_DIR", tmp_path)
    monkeypatch.setattr(stage1, "MODEL_PATH", tmp_path / "stage1_isolation_forest.joblib")
    X = np.zeros((20, 3))
    metrics = stage1.train(X, np.zeros(20, dtype=int))
    assert metrics["evaluation_samples"] == 20
    write_manifest(tmp_path)
    scores = stage1.predict_anomaly_score(stage1.load_model(), X)
    assert np.isfinite(scores).all()
    assert np.all((scores >= 0) & (scores <= 100))


def test_paired_benchmark_uses_same_holdout_without_replacing_model(tmp_path, monkeypatch):
    from backend.scripts.compare_stage1 import paired_comparison
    rng = np.random.default_rng(43)
    train_benign = rng.normal(0, 1, (60, 4))
    train_attacks = rng.normal(5, 1, (30, 4))
    test_benign = rng.normal(0, 1, (20, 4))
    test_attacks = rng.normal(5, 1, (10, 4))
    train = np.vstack([train_benign, train_attacks])
    labels = np.array([0] * 60 + [1] * 30)
    test = np.vstack([test_benign, test_attacks])
    truth = np.array([0] * 20 + [1] * 10)

    # The comparison script must not touch the user's currently configured models/.
    placeholder = tmp_path / "protected.joblib"
    placeholder.write_bytes(b"keep original")
    monkeypatch.setattr(stage1, "MODELS_DIR", tmp_path)
    monkeypatch.setattr(stage1, "MODEL_PATH", placeholder)
    result = paired_comparison(train, labels, test, truth)
    assert result["holdout_samples"] == 30
    for side in ("before", "after"):
        assert all(0 <= result[side][field] <= 1 for field in ("precision", "recall", "f1"))
    assert set(result["delta"]) == {"precision", "recall", "f1"}
    assert placeholder.read_bytes() == b"keep original"
