import numpy as np
import pandas as pd

from backend.services.ml_pipeline import FEATURE_COLS, load_dataset, preprocess_single
from backend.services.stage1_isolation_forest import NumpyIsolationForest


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


def test_isolation_score_independent_of_batch_size():
    np.random.seed(42)
    data = np.arange(200, dtype=float).reshape(100, 2)
    model = NumpyIsolationForest(n_estimators=8, max_samples=32).fit(data)
    single = model._raw_scores(data[:1])[0]
    batch = model._raw_scores(data)[0]
    assert np.isclose(single, batch)
    assert single != 0.5
