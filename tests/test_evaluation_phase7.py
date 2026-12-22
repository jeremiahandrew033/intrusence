"""Phase 7 ingestion and evaluation contracts (no production files)."""
import json

import numpy as np
import pandas as pd
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.api.routers import ml
from backend.scripts.import_cicids import import_cicids, normalize_label
from backend.services.evaluation import classification_metrics, exclude_small_classes
from backend.services.ml_pipeline import FEATURE_COLS


def test_cicids_label_variants_and_unknown():
    assert normalize_label(" BENIGN ") == "BENIGN"
    assert normalize_label("DoS slowloris") == "DoS Slowloris"
    assert normalize_label("DoS Slowhttptest") == "DoS SlowHTTPTest"
    assert normalize_label("Web Attack – Sql Injection") == "Web Attack-SQL Injection"
    assert normalize_label("FTP-Patator") == "FTP-Patator"
    assert normalize_label("Heartbleed") is None


def test_real_csv_cleaning_counts_and_no_overwrite(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    output = tmp_path / "processed" / "clean.csv"
    def row(label, port=80, bad=False):
        features = {key: 1.0 for key in FEATURE_COLS}
        features["Destination Port"] = port
        features["Flow Bytes/s"] = float("inf") if bad else 4.0
        return {**features, " Label": label}

    # A duplicate is repeated across two input files, not only within one chunk.
    pd.DataFrame([
        row(" BENIGN ", 80),
        row("Web Attack – Brute Force", 443),
        row("Heartbleed", 4444),
        row("DDoS", 500, bad=True),
    ]).to_csv(raw / "a.csv", index=False)
    pd.DataFrame([
        row("BENIGN", 80),
        row("DoS Slowhttptest", 81),
    ]).to_csv(raw / "b.csv", index=False)

    summary = import_cicids(raw, output, chunk_size=2)
    assert summary["files"] == 2
    assert summary["input_rows"] == 6
    assert summary["invalid_feature_rows"] == 1
    assert summary["duplicates_removed"] == 1
    assert summary["excluded_labels"] == {"Heartbleed": 1}
    assert summary["after"] == {
        "BENIGN": 1,
        "DoS SlowHTTPTest": 1,
        "Web Attack-Brute Force": 1,
    }
    assert summary["output_rows"] == 3
    clean = pd.read_csv(output)
    assert len(clean) == 3
    assert list(clean.columns) == [*FEATURE_COLS, "Label"]
    with pytest.raises(FileExistsError):
        import_cicids(raw, output)
    assert len(pd.read_csv(output)) == 3
    with pytest.raises(ValueError, match="outside"):
        import_cicids(raw, raw / "output.csv")


def test_per_class_metrics_and_rare_class_exclusion():
    metric = classification_metrics(
        ["BENIGN", "BENIGN", "DDoS", "DDoS"],
        ["BENIGN", "DDoS", "DDoS", "BENIGN"],
        ["BENIGN", "DDoS"],
    )
    assert metric["confusion_matrix"] == [[1, 1], [1, 1]]
    assert metric["benign_false_positive_rate"] == 0.5
    assert metric["per_class"]["BENIGN"] == {
        "precision": 0.5, "recall": 0.5, "f1": 0.5, "support": 2, "predicted": 2,
    }
    labels = np.array(["BENIGN"] * 12 + ["DDoS"] * 12 + ["PortScan"])
    features = np.arange(25).reshape(-1, 1)
    binary = (labels != "BENIGN").astype(int)
    X, y, names, excluded = exclude_small_classes(features, binary, labels, min_count=10)
    assert len(X) == len(y) == len(names) == 24
    assert excluded == {"PortScan": 1}
    with pytest.raises(ValueError, match="BENIGN"):
        exclude_small_classes(features[12:], binary[12:], labels[12:], min_count=10)


def test_metrics_endpoint_provenance_and_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(ml, "MODELS_DIR", tmp_path)
    app = FastAPI()
    app.include_router(ml.router)
    app.dependency_overrides[ml.get_current_user] = lambda: object()
    with TestClient(app) as client:
        assert client.get("/api/ml/metrics").status_code == 404
        path = tmp_path / "metrics.json"
        path.write_text("{invalid", encoding="utf-8")
        assert client.get("/api/ml/metrics").status_code == 503
        report = {"pipeline": {"accuracy": 0.73, "confusion_matrix": [[2]]}, "dataset_label": "synthetic"}
        path.write_text(json.dumps(report), encoding="utf-8")
        data = client.get("/api/ml/metrics").json()
        assert data["dataset_label"] == "synthetic"
        assert data["synthetic_warning"] is True
        assert "not evidence" in data["provenance_warning"]
        report.pop("dataset_label")
        path.write_text(json.dumps(report), encoding="utf-8")
        legacy = client.get("/api/ml/metrics").json()
        assert legacy["dataset_label"] == "unverified"
        assert legacy["synthetic_warning"] is False
        report["dataset_label"] = "cicids2017"
        path.write_text(json.dumps(report), encoding="utf-8")
        real = client.get("/api/ml/metrics").json()
        assert real["dataset_label"] == "cicids2017"
        assert real["synthetic_warning"] is False
