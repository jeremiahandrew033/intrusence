"""API contract coverage backed by temporary SQLite databases.

Tests do not use or modify the developer's ainids.db, models or .env.
"""
import csv
import io
import secrets
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import numpy as np
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.api.routers import analytics, dashboard, events, ml, reports
from backend.config.settings import get_settings
from backend.db import session as db_session
from backend.db.models import Alert, TrafficEvent
from backend.services.inference_engine import write_event_to_db


@pytest.fixture
def api(tmp_path, monkeypatch):
    db_url = "sqlite:///" + (tmp_path / "api.db").as_posix()
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    db_session.Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(db_session, "SessionLocal", factory)
    monkeypatch.setenv("SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("DATABASE_URL", db_url)
    get_settings.cache_clear()

    def override_db():
        with factory() as db:
            yield db

    app = FastAPI()
    for router in (
        events.events_router, events.alerts_router,
        analytics.router, reports.router, dashboard.router, ml.router,
    ):
        app.include_router(router)
    app.dependency_overrides[events.get_db] = override_db
    app.dependency_overrides[events.get_current_user] = lambda: SimpleNamespace(
        id=1, role="admin", username="api-test"
    )
    with TestClient(app) as client:
        yield client, factory, tmp_path
    engine.dispose()
    get_settings.cache_clear()


def _result(prediction, attack, risk, severity, source, source_kind, anomalous):
    return {
        "prediction": prediction,
        "attack_type": attack,
        "source_ip": source,
        "destination_ip": "192.0.2.20",
        "protocol": "TCP",
        "confidence": 0.93,
        "risk_score": risk,
        "risk_components": {"attack_frequency": {
            "raw": 2, "normalized": 10, "weight": 0.15, "contribution": 1.5,
        }},
        "severity": severity,
        "data_source": source_kind,
        "is_anomaly": anomalous,
        "anomaly_score": 70 if anomalous else 10,
    }


def populate(factory):
    at = datetime.now(timezone.utc) - timedelta(minutes=1)
    entries = [
        _result("MALICIOUS", "DDoS", 70, "HIGH", "203.0.113.1", "demo", True),
        _result("BENIGN", None, 0, "LOW", "10.0.0.7", "dataset", False),
        _result("MALICIOUS", "PortScan", 90, "CRITICAL", "203.0.113.9", "live", True),
    ]
    with factory() as db:
        for index, entry in enumerate(entries):
            write_event_to_db(db, entry, timestamp=at + timedelta(seconds=index),
                              alert_threshold=30, alert_dedup_window_seconds=300)


def test_events_filters_pagination(api):
    client, factory, _ = api
    populate(factory)
    first = client.get("/api/events", params={"page": 1, "page_size": 2})
    assert first.status_code == 200
    assert first.json()["total"] == 3 and first.json()["pages"] == 2
    assert len(first.json()["items"]) == 2
    second = client.get("/api/events", params={"page": 2, "page_size": 2}).json()
    assert len(second["items"]) == 1
    assert not ({row["id"] for row in first.json()["items"]} &
                {row["id"] for row in second["items"]})
    assert client.get("/api/events", params={"page": 0}).status_code == 422
    assert client.get("/api/events", params={"page_size": 101}).status_code == 422

    for params, expected in [
        ({"prediction": "malicious"}, 2),
        ({"prediction": "benign"}, 1),
        ({"severity": "critical"}, 1),
        ({"attack_type": "DDoS"}, 1),
        ({"data_source": "live"}, 1),
        ({"source_ip": "203.0.113."}, 2),
        ({"data_source": "dataset", "prediction": "malicious"}, 0),
    ]:
        result = client.get("/api/events", params=params)
        assert result.status_code == 200
        assert result.json()["total"] == expected


def test_analytics_and_dashboard_empty_database(api):
    client, _, _ = api
    summary = client.get("/api/analytics/summary").json()
    assert summary == {
        "total_events": 0, "benign": 0, "malicious": 0,
        "detection_rate": 0.0, "avg_risk_score": 0.0,
    }
    assert client.get("/api/analytics/threat-distribution").json() == []
    assert client.get("/api/analytics/radar").json() == []
    hourly = client.get("/api/analytics/hourly").json()
    assert len(hourly) == 24
    assert sum(row["benign"] + row["malicious"] for row in hourly) == 0
    severity = client.get("/api/analytics/severity-trend").json()
    assert len(severity) == 8
    assert sum(sum(row[k] for k in ("critical", "high", "medium", "low")) for row in severity) == 0

    stats = client.get("/api/dashboard/stats").json()
    assert stats["totalTraffic"] == 0
    assert stats["anomaliesDetected"] == 0
    assert stats["activeThreats"] == 0
    assert stats["currentRiskScore"] == 0
    assert stats["recentFeed"] == []
    assert stats["dataSources"] == []
    assert client.get("/api/dashboard/trend").json() == []
    assert client.get("/api/dashboard/threats").json() == []


def test_analytics_and_dashboard_populated_database(api):
    client, factory, _ = api
    populate(factory)
    summary = client.get("/api/analytics/summary").json()
    assert summary["total_events"] == 3
    assert summary["benign"] == 1
    assert summary["malicious"] == 2
    assert summary["detection_rate"] == 66.7
    assert summary["avg_risk_score"] == 80.0
    distribution = client.get("/api/analytics/threat-distribution").json()
    assert {row["name"]: row["value"] for row in distribution} == {"DDoS": 1, "PortScan": 1}
    radar = client.get("/api/analytics/radar").json()
    assert {row["subject"]: row["A"] for row in radar} == {"DDoS": 100, "PortScan": 100}
    hourly = client.get("/api/analytics/hourly").json()
    assert sum(row["benign"] for row in hourly) == 1
    assert sum(row["malicious"] for row in hourly) == 2
    sev = client.get("/api/analytics/severity-trend").json()
    assert sum(row["high"] for row in sev) == 1
    assert sum(row["critical"] for row in sev) == 1
    assert sum(row["low"] for row in sev) == 1

    stats = client.get("/api/dashboard/stats").json()
    assert stats["totalTraffic"] == 3
    assert stats["anomaliesDetected"] == 2
    assert stats["activeThreats"] == 2
    assert stats["currentRiskScore"] == 80
    assert stats["dataSources"] == ["dataset", "demo", "live"]
    assert len(stats["recentFeed"]) == 2
    assert stats["riskComponents"]["attack_frequency"] == 10
    assert len(client.get("/api/dashboard/trend").json()) == 3
    assert {row["name"]: row["value"] for row in client.get("/api/dashboard/threats").json()} == {
        "DDoS": 1, "PortScan": 1,
    }


def test_report_csv_header_counts_filters_and_limits(api):
    client, factory, _ = api
    empty_events = list(csv.reader(io.StringIO(client.get("/api/reports/events/csv").text)))
    assert len(empty_events) == 1
    empty_alerts = list(csv.reader(io.StringIO(client.get("/api/reports/alerts/csv").text)))
    assert len(empty_alerts) == 1
    populate(factory)

    response = client.get("/api/reports/events/csv")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert len(rows) == 3
    assert set(rows[0]) == {
        "id", "timestamp", "source_ip", "destination_ip", "source_port",
        "destination_port", "protocol", "packet_count", "byte_count",
        "prediction", "attack_type", "confidence", "risk_score",
        "severity", "data_source", "model_version",
    }
    malicious = list(csv.DictReader(io.StringIO(client.get(
        "/api/reports/events/csv", params={"prediction": "MALICIOUS"}).text)))
    assert len(malicious) == 2
    assert len(list(csv.DictReader(io.StringIO(client.get(
        "/api/reports/events/csv", params={"limit": 1}).text)))) == 1
    assert client.get("/api/reports/events/csv", params={"limit": 0}).status_code == 422

    alert_rows = list(csv.DictReader(io.StringIO(client.get("/api/reports/alerts/csv").text)))
    assert len(alert_rows) == 2
    assert set(alert_rows[0]) == {
        "id", "event_id", "timestamp", "source_ip", "destination_ip",
        "attack_type", "severity", "confidence", "risk_score",
        "status", "description", "occurrence_count",
    }
    assert len(list(csv.DictReader(io.StringIO(client.get(
        "/api/reports/alerts/csv", params={"limit": 1}).text)))) == 1


def test_full_inference_endpoint_real_estimators_and_database(api, monkeypatch):
    client, factory, directory = api
    import joblib
    from backend.services import (inference_engine as inference,
                                  ml_pipeline, stage1_isolation_forest as stage1,
                                  stage2_random_forest as stage2)
    from backend.services.model_integrity import write_manifest

    model_dir = directory / "models"
    model_dir.mkdir()
    monkeypatch.setattr(stage1, "MODELS_DIR", model_dir)
    monkeypatch.setattr(stage1, "MODEL_PATH", model_dir / "stage1_isolation_forest.joblib")
    monkeypatch.setattr(stage2, "MODELS_DIR", model_dir)
    monkeypatch.setattr(stage2, "MODEL_PATH", model_dir / "stage2_random_forest.joblib")
    monkeypatch.setattr(stage2, "ENCODER_PATH", model_dir / "label_encoder.joblib")
    monkeypatch.setattr(ml_pipeline, "MODELS_DIR", model_dir)
    monkeypatch.setattr(ml_pipeline, "SCALER_PATH", model_dir / "scaler.joblib")
    monkeypatch.setattr(inference, "_bundle", None)
    monkeypatch.setattr(inference, "_models_loaded", False)
    monkeypatch.setattr(inference, "_model_error", None)

    rng = np.random.default_rng(27)
    count = len(ml_pipeline.FEATURE_COLS)
    benign = rng.normal(0, 1, (55, count))
    attack = rng.normal(6, 1, (55, count))
    original = np.vstack([benign, attack]).astype(np.float32)
    labels = np.array(["BENIGN"] * 55 + ["DDoS"] * 55)
    binary = np.array([0] * 55 + [1] * 55)
    scaler = ml_pipeline.build_scaler(original)
    scaled = scaler.transform(original)
    ml_pipeline.save_scaler(scaler)
    stage1.train(scaled, binary)
    stage2.train(scaled, labels)
    write_manifest(model_dir)

    assert inference.load_models()
    assert inference.model_load_error() is None
    features = dict(zip(ml_pipeline.FEATURE_COLS, (float(v) for v in attack[5])))
    response = client.post("/api/ml/predict", json={
        "features": features, "source_ip": "203.0.113.77",
        "data_source": "demo", "asset_criticality": 5,
    })
    assert response.status_code == 200, response.text
    row = response.json()
    assert row["prediction"] == "MALICIOUS"
    assert row["attack_type"] == "DDoS"
    assert 0 <= row["anomaly_score"] <= 100
    assert isinstance(row["is_anomaly"], bool)
    assert 0 <= row["risk_score"] <= 100
    assert row["risk_components"]["attack_frequency"]["raw"] == 0
    assert sum(v["contribution"] for v in row["risk_components"].values()) == row["risk_score"]

    stored = client.get("/api/events", params={"prediction": "MALICIOUS"}).json()
    assert stored["total"] == 1
    assert stored["items"][0]["risk_components"] == row["risk_components"]
    with factory() as db:
        assert db.query(TrafficEvent).count() == 1
        assert db.query(Alert).count() <= 1

    # A legacy Stage 1 bundle has the old API, and must fail closed.
    joblib.dump({"old_model": "NumpyIsolationForest"}, stage1.MODEL_PATH)
    write_manifest(model_dir)
    assert not inference.load_models()
    assert "retrain required" in inference.model_load_error()
    assert client.get("/api/ml/status").json()["model_error"] is not None
