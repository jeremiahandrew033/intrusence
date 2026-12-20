"""Alert deduplication, enrichment, history and pagination regressions."""
from datetime import datetime, timedelta, timezone
import sqlite3

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from backend.api.routers import events
from backend.db import session
from backend.db.models import Alert, AlertAuditLog, TrafficEvent, User
from backend.services.inference_engine import write_event_to_db


@pytest.fixture
def database(tmp_path):
    engine = create_engine("sqlite:///" + (tmp_path / "alerts.db").as_posix())
    session.Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        yield db, factory
    engine.dispose()


def event_result(
    source="198.51.100.10", attack="PortScan", score=62, severity="HIGH",
    prediction="MALICIOUS", components=None,
):
    return {
        "prediction": prediction,
        "attack_type": attack,
        "source_ip": source,
        "destination_ip": "192.0.2.100",
        "protocol": "TCP",
        "confidence": 0.95,
        "risk_score": score,
        "severity": severity,
        "data_source": "demo",
        "risk_components": components or {"attack_frequency": {
            "raw": 3, "normalized": 15.0, "weight": 0.15, "contribution": 2.25,
        }},
    }


def write(db, when, **kw):
    result = event_result(**kw)
    return write_event_to_db(
        db, result, timestamp=when, alert_threshold=30,
        alert_dedup_window_seconds=300,
    )


def test_dedup_identity_open_status_and_expiration(database):
    db, _ = database
    t0 = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
    first = write(db, t0)
    alert = db.query(Alert).one()
    alert_id = alert.id
    assert alert.event_id == first.id
    assert alert.occurrence_count == 1

    second = write(db, t0 + timedelta(seconds=299), score=10, severity="LOW")
    db.refresh(alert)
    assert db.query(Alert).count() == 1
    assert alert.occurrence_count == 2
    assert alert.event_id == first.id  # Keep the highest-risk representative event.
    assert alert.risk_score == 62
    assert alert.last_seen_at == t0 + timedelta(seconds=299)

    alert.status = "INVESTIGATING"
    db.commit()
    write(db, t0 + timedelta(seconds=301), score=67, severity="HIGH")
    db.refresh(alert)
    assert alert.occurrence_count == 3
    assert alert.risk_score == 67
    assert alert.event_id != first.id

    # Another source/attack never deduplicates.
    write(db, t0 + timedelta(seconds=302), source="198.51.100.12")
    write(db, t0 + timedelta(seconds=302), attack="DDoS")
    assert db.query(Alert).count() == 3

    # Window expiry uses the latest malicious observation, not status-updated time.
    write(db, t0 + timedelta(seconds=602))
    assert db.query(Alert).count() == 4
    assert db.get(Alert, alert_id).occurrence_count == 3

    # RESOLVED and FALSE_POSITIVE alerts are not reopened.
    alert.status = "RESOLVED"
    db.commit()
    write(db, t0 + timedelta(seconds=603))
    assert db.query(Alert).count() == 4  # Newest open alert absorbs this.
    newer = (db.query(Alert).filter(Alert.source_ip == "198.51.100.10", Alert.attack_type == "PortScan")
             .order_by(Alert.id.desc()).first())
    newer.status = "FALSE_POSITIVE"
    db.commit()
    write(db, t0 + timedelta(seconds=604))
    assert db.query(Alert).count() == 5


def test_severity_and_risk_only_escalate(database):
    db, _ = database
    t0 = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
    low = write(db, t0, score=61, severity="HIGH")
    alert = db.query(Alert).one()
    original = alert.id
    high = write(db, t0 + timedelta(seconds=10), score=90, severity="CRITICAL",
                 components={"attack_frequency": {"raw": 20, "normalized": 100, "weight": 0.15, "contribution": 15}})
    db.refresh(alert)
    assert alert.id == original and alert.event_id == high.id
    assert alert.risk_score == 90 and alert.severity == "CRITICAL"
    assert alert.occurrence_count == 2
    write(db, t0 + timedelta(seconds=11), score=55, severity="LOW")
    db.refresh(alert)
    assert alert.risk_score == 90 and alert.severity == "CRITICAL"
    assert alert.event_id == high.id and alert.occurrence_count == 3
    assert db.get(TrafficEvent, low.id) is not None


def test_no_dedup_without_identifying_source_and_no_benign_alert(database):
    db, _ = database
    now = datetime(2026, 12, 19, tzinfo=timezone.utc)
    write(db, now, source=None)
    write(db, now + timedelta(seconds=1), source=None)
    write(db, now + timedelta(seconds=2), prediction="BENIGN")
    assert db.query(Alert).count() == 2
    assert db.query(TrafficEvent).count() == 3


def test_api_audit_history_notes_and_pagination(database):
    db, factory = database
    analyst = User(username="triage", role="analyst", password_hash="unused")
    db.add(analyst)
    db.commit()
    t0 = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
    first = write(db, t0, source="203.0.113.1")
    primary = db.query(Alert).one()
    primary_id = primary.id
    write(db, t0 + timedelta(seconds=3), source="203.0.113.1", score=88, severity="CRITICAL")
    for i in range(2, 28):
        write(db, t0 + timedelta(seconds=i), source=f"203.0.113.{i}", score=61, severity="HIGH")
    assert db.query(Alert).count() == 27

    def override_db():
        with factory() as other:
            yield other

    app = FastAPI()
    app.include_router(events.alerts_router)
    app.dependency_overrides[events.get_db] = override_db
    app.dependency_overrides[events.get_current_user] = lambda: analyst
    with TestClient(app) as client:
        page1 = client.get("/api/alerts", params={"page": 1, "page_size": 10})
        assert page1.status_code == 200
        assert page1.json()["total"] == 27
        assert page1.json()["page_size"] == 10
        assert page1.json()["pages"] == 3
        assert len(page1.json()["items"]) == 10

        page3 = client.get("/api/alerts", params={"page": 3, "page_size": 10}).json()
        assert len(page3["items"]) == 7
        all_ids = [item["id"] for p in [1, 2, 3]
                   for item in client.get("/api/alerts", params={"page": p}).json()["items"]]
        assert len(all_ids) == len(set(all_ids)) == 27

        crit = client.get("/api/alerts", params={"severity": "critical", "page_size": 5}).json()
        assert crit["total"] == 1 and crit["items"][0]["id"] == primary_id
        assert crit["items"][0]["occurrence_count"] == 2
        assert client.get("/api/alerts", params={"page_size": 101}).status_code == 422
        assert client.get("/api/alerts/999999").status_code == 404

        first_update = client.patch(f"/api/alerts/{primary_id}/status",
                                    json={"status": "INVESTIGATING", "note": "Checked IDS evidence"})
        assert first_update.status_code == 200
        note_only = client.patch(f"/api/alerts/{primary_id}/status",
                                 json={"status": "INVESTIGATING", "note": "Escalate to incident lead"})
        assert note_only.status_code == 200
        assert client.patch(f"/api/alerts/{primary_id}/status",
                            json={"status": "INVESTIGATING"}).status_code == 200
        assert client.patch(f"/api/alerts/{primary_id}/status",
                            json={"status": "CLOSED"}).status_code == 400
        assert client.patch(f"/api/alerts/{primary_id}/status",
                            json={"status": "RESOLVED", "note": "x" * 2001}).status_code == 422
        detail_response = client.get(f"/api/alerts/{primary_id}")
        assert detail_response.status_code == 200
        detail = detail_response.json()
        assert detail["alert"]["occurrence_count"] == 2
        assert detail["alert"]["status"] == "INVESTIGATING"
        assert detail["event"]["id"] != first.id
        assert detail["event"]["risk_score"] == 88
        assert detail["risk_components"] == detail["event"]["risk_components"]
        assert len(detail["audit_history"]) == 2
        assert [(item["old_status"], item["new_status"]) for item in detail["audit_history"]] == [
            ("NEW", "INVESTIGATING"), ("INVESTIGATING", "INVESTIGATING"),
        ]
        assert [item["note"] for item in detail["audit_history"]] == [
            "Checked IDS evidence", "Escalate to incident lead",
        ]
        assert all(item["username"] == "triage" for item in detail["audit_history"])
        filtered = client.get("/api/alerts", params={"status": "investigating"}).json()
        assert filtered["total"] == 1 and filtered["items"][0]["id"] == primary_id


def test_existing_sqlite_columns_are_added_in_place(tmp_path):
    path = tmp_path / "legacy.db"
    url = "sqlite:///" + path.as_posix()
    engine = create_engine(url)
    session.Base.metadata.create_all(engine)
    with engine.begin() as connection:
        connection.exec_driver_sql("INSERT INTO users (username, password_hash, role, created_at) "
                                   "VALUES ('preserved', 'unused', 'admin', '2025-01-01 00:00:00')")
        connection.exec_driver_sql("ALTER TABLE alerts DROP COLUMN last_seen_at")
        connection.exec_driver_sql("ALTER TABLE alert_audit_log DROP COLUMN note")
    engine.dispose()
    session.init_db(url)
    try:
        with session.engine.connect() as connection:
            cols = {col["name"] for col in inspect(connection).get_columns("alerts")}
            audit_cols = {col["name"] for col in inspect(connection).get_columns("alert_audit_log")}
            assert "last_seen_at" in cols and "note" in audit_cols
            assert connection.exec_driver_sql("SELECT COUNT(*) FROM users").scalar() == 1
        # Running startup again is idempotent and preserves all existing records.
        session.init_db(url)
        with session.engine.connect() as connection:
            assert connection.exec_driver_sql("SELECT COUNT(*) FROM users").scalar() == 1
    finally:
        session.engine.dispose()
