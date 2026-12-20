"""Security regression tests use private model files and SQLite databases."""
from datetime import datetime, timedelta, timezone
import secrets

from fastapi import FastAPI
from fastapi.testclient import TestClient
import joblib
import pytest

from backend.api.routers import auth, ml
from backend.config.settings import get_settings
from backend.db import session
from backend.db.models import TrafficEvent, User
from backend.scripts.seed_demo_data import seed_users
from backend.services import inference_engine as inference, ml_pipeline, model_integrity
from backend.services import stage1_isolation_forest as stage1, stage2_random_forest as stage2
from backend.utils import security


@pytest.fixture
def database(tmp_path, monkeypatch):
    for key in ("engine", "SessionLocal"):
        monkeypatch.setattr(session, key, getattr(session, key))
    session.init_db("sqlite:///" + (tmp_path / "isolated.db").as_posix())
    with session.SessionLocal() as db:
        yield db
    session.engine.dispose()


@pytest.fixture
def client(database, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("LIVE_INGEST_ENABLED", "false")
    monkeypatch.setattr(security, "_secret_key", get_settings().SECRET_KEY)
    for role in ("analyst", "admin"):
        database.add(User(username=role, role=role, password_hash="unused"))
    database.commit()
    app = FastAPI()
    app.include_router(auth.router)
    app.include_router(ml.router)
    with TestClient(app) as http:
        yield http


def headers(role, delta=None):
    token = security.create_access_token({"sub": role}, delta)
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("action", ["start", "stop"])
def test_simulation_requires_admin(client, action):
    response = client.post("/api/ml/simulate/" + action, headers=headers("analyst"), json={})
    assert response.status_code == 403


def test_predict_permissions_and_settings_cache(client, database, monkeypatch):
    path = "/api/ml/predict"
    live = {"features": {}, "data_source": "live"}
    admin, analyst = headers("admin"), headers("analyst")
    assert client.post(path, json=live, headers=admin).status_code == 403
    before = get_settings()
    monkeypatch.setenv("LIVE_INGEST_ENABLED", "true")
    assert get_settings() is before and not before.LIVE_INGEST_ENABLED
    get_settings.cache_clear()
    assert client.post(path, json=live, headers=analyst).status_code == 403
    assert database.query(TrafficEvent).count() == 0
    monkeypatch.setattr(inference, "models_loaded", lambda: True)
    monkeypatch.setattr(inference, "predict_from_features", lambda **kw: dict(
        data_source=kw["data_source"], prediction="BENIGN", confidence=1, risk_score=0, severity="LOW"))
    assert client.post(path, json=live, headers=admin).json()["data_source"] == "live"
    assert client.post(path, json={"features": {}}, headers=analyst).json()["data_source"] == "dataset"
    assert [e.data_source for e in database.query(TrafficEvent).order_by(TrafficEvent.id)] == ["live", "dataset"]


def test_live_requires_explicit_opt_in(monkeypatch):
    from backend.config.settings import Settings
    monkeypatch.setenv("SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.delenv("LIVE_INGEST_ENABLED", raising=False)
    assert not Settings(_env_file=None).LIVE_INGEST_ENABLED
    monkeypatch.setenv("LIVE_INGEST_ENABLED", "yes")
    assert not Settings(_env_file=None).LIVE_INGEST_ENABLED


def test_expired_token(client):
    expired = headers("analyst", timedelta(seconds=-60))
    assert client.get("/api/auth/me", headers=expired).status_code == 401


def test_logout_revokes_only_one_session(client):
    first, other = headers("admin"), headers("admin")
    assert first != other
    assert client.get("/api/auth/me", headers=first).status_code == 200
    assert client.post("/api/auth/logout", headers=first).status_code == 204
    assert client.get("/api/auth/me", headers=first).status_code == 401
    assert client.get("/api/auth/me", headers=other).status_code == 200
    assert client.post("/api/auth/logout").status_code == 401


def test_seed_requires_passwords_and_preserves_existing(database, monkeypatch):
    monkeypatch.delenv("INTRUSENCE_SEED_ADMIN_PASSWORD", raising=False)
    with pytest.raises(ValueError):
        seed_users(database)
    monkeypatch.setenv("INTRUSENCE_SEED_ADMIN_PASSWORD", secrets.token_urlsafe(20))
    monkeypatch.setenv("INTRUSENCE_SEED_ANALYST_PASSWORD", secrets.token_hex(4))
    with pytest.raises(ValueError):
        seed_users(database)
    assert not database.new and database.query(User).count() == 0
    password = secrets.token_hex(6)
    monkeypatch.setenv("INTRUSENCE_SEED_ANALYST_PASSWORD", password)
    seed_users(database)
    monkeypatch.delenv("INTRUSENCE_SEED_ADMIN_PASSWORD")
    monkeypatch.delenv("INTRUSENCE_SEED_ANALYST_PASSWORD")
    seed_users(database)
    assert database.query(User).count() == 2
    assert security.verify_password(password, database.query(User).filter_by(username="analyst").one().password_hash)


def test_utc_storage_and_legacy_read(database):
    moment = datetime(2025, 3, 2, 7, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    database.add(TrafficEvent(timestamp=moment, data_source="demo", prediction="BENIGN"))
    database.commit()
    conn = database.connection()
    assert conn.exec_driver_sql("SELECT timestamp FROM traffic_events").scalar().endswith("02:00:00.000000+00:00")
    conn.exec_driver_sql("INSERT INTO traffic_events (timestamp, data_source, prediction) "
                         "VALUES ('2025-03-02 02:00:00', 'demo', 'BENIGN')")
    rows = database.query(TrafficEvent).all()
    assert len(rows) == 2
    assert all(row.timestamp == moment and row.timestamp.tzinfo == timezone.utc for row in rows)


@pytest.mark.parametrize("index", range(4))
def test_integrity_before_deserialization(tmp_path, monkeypatch, caplog, index):
    paths = []
    for module, attr in [(stage1, "MODEL_PATH"), (stage2, "MODEL_PATH"),
                         (stage2, "ENCODER_PATH"), (ml_pipeline, "SCALER_PATH")]:
        path = tmp_path / getattr(module, attr).name
        monkeypatch.setattr(module, attr, path)
        joblib.dump({"fixture": path.name}, path)
        paths.append(path)
    for key in ("_bundle", "_models_loaded", "_model_error"):
        monkeypatch.setattr(inference, key, getattr(inference, key))
    # This regression checks manifest verification, not estimator compatibility.
    monkeypatch.setattr(stage1, "validate_model", lambda model: model)
    assert not inference.load_models()
    assert "Missing models/MANIFEST.json" in caplog.text
    model_integrity.write_manifest(tmp_path)
    assert inference.load_models()
    paths[index].write_bytes(b"changed")
    monkeypatch.setattr(joblib, "load", lambda *_: pytest.fail("Deserialized an unverified bundle"))
    assert not inference.load_models()
    assert "SHA-256 mismatch" in caplog.text and paths[index].name in caplog.text
    assert not inference.models_loaded() and inference._bundle is None
    with pytest.raises(RuntimeError):
        inference.predict_from_features({})
