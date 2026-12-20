import numpy as np
import pandas as pd

from backend.services.ml_pipeline import FEATURE_COLS, load_dataset, preprocess_single
from backend.services import stage1_isolation_forest as stage1
from backend.services.model_integrity import write_manifest


def test_missing_feature_columns_are_filled(tmp_path):
    path = tmp_path / "flows.csv"
    pd.DataFrame({"Destination Port": [80], "Label": ["BENIGN"]}).to_csv(path, index=False)
    data = load_dataset(path)
    assert all(col in data for col in FEATURE_COLS)
    assert data.loc[0, "Flow Duration"] == 0


def test_single_inference_handles_invalid_values():
    row = preprocess_single({"Destination Port": None, "Flow Duration": "invalid"})
    assert row.shape == (1, len(FEATURE_COLS))
    assert np.isfinite(row).all()


def test_isolation_score_independent_of_batch_size(tmp_path, monkeypatch):
    # The production Stage 1 model is now a versioned sklearn bundle. Train and
    # load in an isolated directory; never overwrite the user's model artifacts.
    rng = np.random.default_rng(42)
    data = rng.normal(size=(100, 2))
    monkeypatch.setattr(stage1, "MODELS_DIR", tmp_path)
    monkeypatch.setattr(stage1, "MODEL_PATH", tmp_path / "stage1_isolation_forest.joblib")
    stage1.train(data, np.zeros(len(data), dtype=int))
    write_manifest(tmp_path)
    model = stage1.load_model()
    assert model is not None

    score_single = stage1.predict_anomaly_score(model, data[:1])[0]
    score_batch = stage1.predict_anomaly_score(model, data)[0]
    assert np.isclose(score_single, score_batch)
    assert 0.0 <= score_single <= 100.0

    # The binary outlier flag must also be independent of inference batch size.
    flag_single = stage1.is_anomaly(model, data[:1])[0]
    flag_batch = stage1.is_anomaly(model, data)[0]
    assert bool(flag_single) == bool(flag_batch)
