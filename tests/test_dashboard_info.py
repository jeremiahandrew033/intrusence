import sqlite3
import secrets

from fastapi.testclient import TestClient

from backend.db import session
from backend.services import inference_engine, risk_engine


def test_legacy_sqlite_upgrade(tmp_path, monkeypatch):
    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE traffic_events (id INTEGER PRIMARY KEY)")
        db.execute("INSERT INTO traffic_events VALUES (7)")
    db.close()
    for key in ("engine", "SessionLocal"):
        monkeypatch.setattr(session, key, getattr(session, key))
    for _ in range(2):
        session.init_db(f"sqlite:///{path.as_posix()}")
        with session.engine.connect() as conn:
            assert conn.exec_driver_sql("SELECT id, is_anomaly FROM traffic_events").one() == (7, None)
        session.engine.dispose()


def test_dashboard_and_system_info(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("DATABASE_URL", "sqlite:///" + (tmp_path / "monitor.db").as_posix())
    from backend.main import app
    from backend.utils.security import get_current_user
    from backend.api.routers.dashboard import get_dashboard_stats
    from backend.db.models import Alert

    for key in ("engine", "SessionLocal"):
        monkeypatch.setattr(session, key, getattr(session, key))
    monkeypatch.setattr(inference_engine, "load_models", lambda: False)
    with TestClient(app) as client:
        assert client.get("/api/system/info").status_code == 401
        monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: object())
        for loaded in (True, False):
            monkeypatch.setattr(inference_engine, "_models_loaded", loaded)
            assert client.get("/api/system/info").json() == {
                "db_dialect": "sqlite", "db_filename": "monitor.db",
                "version": app.version, "models_loaded": loaded,
                "risk_weights": risk_engine.DEFAULT_WEIGHTS,
            }
        with session.SessionLocal() as db:
            assert get_dashboard_stats(db)["dataSources"] == []
            result = dict(prediction="BENIGN", confidence=0.5, risk_score=10,
                          severity="LOW", data_source="demo", is_anomaly=True)
            inference_engine.write_event_to_db(db, result)
            assert get_dashboard_stats(db)["dataSources"] == ["demo"]
            for source in ("dataset", "live"):
                result.update(prediction="MALICIOUS", is_anomaly=False, data_source=source,
                              risk_score=70, severity="HIGH", anomaly_score=25)
                inference_engine.write_event_to_db(db, result)
            db.query(Alert).first().status = "RESOLVED"
            db.commit()
        stats = client.get("/api/dashboard/stats").json()
        assert stats["dataSources"] == ["dataset", "demo", "live"]
        assert stats["totalTraffic"] == 3 and stats["anomaliesDetected"] == 1
        assert stats["activeThreats"] == 1
        assert {e["data_source"] for e in stats["recentFeed"]} == {"dataset", "live"}
    session.engine.dispose()
