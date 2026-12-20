import numpy as np
import pytest

from backend.services import stage2_random_forest as stage2
from backend.services.evaluation import classification_metrics


@pytest.mark.parametrize("classifier", ["centroid", "random-forest"])
def test_classifier_round_trip(tmp_path, monkeypatch, classifier):
    monkeypatch.setattr(stage2, "MODELS_DIR", tmp_path)
    monkeypatch.setattr(stage2, "MODEL_PATH", tmp_path / "model.joblib")
    monkeypatch.setattr(stage2, "ENCODER_PATH", tmp_path / "encoder.joblib")
    X = np.array([[0., 0.], [0., 1.], [10., 10.], [10., 11.]])
    y = np.array(["BENIGN", "BENIGN", "DDoS", "DDoS"])
    metrics = stage2.train(X, y, X, y, classifier=classifier)
    from backend.services.model_integrity import write_manifest
    write_manifest(tmp_path)
    model, encoder = stage2.load_model()
    labels, confidence, probabilities = stage2.predict(model, encoder, X)
    assert np.array_equal(labels, y)
    assert np.allclose(probabilities.sum(axis=1), 1)
    assert np.all((confidence >= 0) & (confidence <= 1))
    assert metrics["accuracy"] == 1


def test_evaluation_confusion_matrix():
    report = classification_metrics(["a", "a", "b"], ["a", "b", "b"], ["a", "b"])
    assert report["confusion_matrix"] == [[1, 1], [0, 1]]
    assert report["accuracy"] == 0.6667
