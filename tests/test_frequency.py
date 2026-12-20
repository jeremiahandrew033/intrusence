from datetime import datetime, timedelta, timezone
import secrets

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.api.routers import events, ml
from backend.api.routers.dashboard import get_dashboard_stats
from backend.db import session
from backend.db.models import TrafficEvent
from backend.services import inference_engine as inference
from backend.services import stage1_isolation_forest as stage1, stage2_random_forest as stage2
from backend.services.frequency import attack_frequency


def test_window_boundary_and_source_isolation():
    engine = create_engine("sqlite://")
    session.Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)
    with sessionmaker(bind=engine)() as db:
        for source, label in [("a", "MALICIOUS"), ("b", "MALICIOUS"), ("a", "BENIGN")]:
            db.add(TrafficEvent(source_ip=source, prediction=label, timestamp=now, data_source="demo"))
        db.commit()
        assert attack_frequency(db, "a", now - timedelta(seconds=1)) == 0
        assert attack_frequency(db, "a", now + timedelta(seconds=59)) == 1
        assert attack_frequency(db, "a", now + timedelta(seconds=60)) == 0
        assert attack_frequency(db, "a", now + timedelta(seconds=10), 10) == 0
        assert attack_frequency(db, None, now) == 0
    engine.dispose()


def test_repeated_attack_scores_and_api_breakdown(tmp_path, monkeypatch):
    engine = create_engine("sqlite:///" + (tmp_path / "frequency.db").as_posix())
    session.Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(session, "SessionLocal", factory)
    monkeypatch.setenv("SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("FREQUENCY_CAP", "20")
    monkeypatch.setenv("FREQUENCY_WINDOW_SECONDS", "60")
    monkeypatch.setattr(inference, "_bundle", (object(), object(), object(), None))
    monkeypatch.setattr(inference, "_models_loaded", True)
    monkeypatch.setattr(stage1, "predict_anomaly_score", lambda *_: [50])
    monkeypatch.setattr(stage1, "is_anomaly", lambda *_: [True])
    monkeypatch.setattr(stage2, "predict", lambda *_: (["Infiltration"], [0.96], None))
    app = FastAPI()
    app.include_router(ml.router)
    app.include_router(events.events_router)
    app.dependency_overrides[ml.get_current_user] = lambda: object()
    body = {"features": {}, "source_ip": "192.0.2.4", "asset_criticality": 5}
    with TestClient(app) as client:
        rows = [client.post("/api/ml/predict", json=body).json() for _ in range(22)]
        assert [r["risk_score"] for r in rows] == [74 + min(i, 20) * 0.75 for i in range(22)]
        assert rows[7]["severity"] == "HIGH" and rows[8]["severity"] == "CRITICAL"
        last = rows[-1]
        assert last["risk_components"]["attack_frequency"] == {
            "raw": 21, "normalized": 100, "weight": 0.15, "contribution": 15}
        assert sum(c["contribution"] for c in last["risk_components"].values()) == last["risk_score"]
        stored = client.get("/api/events").json()["items"][0]
        assert stored["risk_components"] == last["risk_components"]
        assert stored["risk_score"] == last["risk_score"]
        print("Controlled prediction", last["risk_components"], last["risk_score"], last["severity"])
        with factory() as db:
            assert get_dashboard_stats(db)["riskComponents"]["attack_frequency"] > 0
    engine.dispose()
