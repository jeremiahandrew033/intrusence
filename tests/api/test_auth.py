"""
Stage 1 tests — health check, authentication, and protected routes.

Run with:  pytest tests/ -v
"""

import secrets
import pytest
from fastapi.testclient import TestClient


TEST_PASSWORD = secrets.token_urlsafe(24)


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    """Keep auth tests isolated from both local data and cached app settings."""
    from backend.config.settings import get_settings
    from backend.db import session
    path = tmp_path_factory.mktemp("auth") / "users.db"
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("SECRET_KEY", secrets.token_urlsafe(48))
        patch.setenv("DATABASE_URL", "sqlite:///" + path.as_posix())
        get_settings.cache_clear()
        from backend.main import app
        with TestClient(app) as c:
            yield c
        session.engine.dispose()
        get_settings.cache_clear()


@pytest.fixture(scope="module")
def admin_token(client: TestClient) -> str:
    """Create an admin user and return a valid JWT token."""
    from backend.db.session import SessionLocal
    from backend.db.models import User
    from backend.utils.security import hash_password

    db = SessionLocal()
    try:
        existing = db.query(User).filter(User.username == "testadmin").first()
        if not existing:
            user = User(
                username="testadmin",
                password_hash=hash_password(TEST_PASSWORD),
                role="admin",
            )
            db.add(user)
            db.commit()
    finally:
        db.close()

    response = client.post("/api/auth/login", json={
        "username": "testadmin",
        "password": TEST_PASSWORD,
    })
    assert response.status_code == 200
    return response.json()["access_token"]


class TestHealthCheck:
    """Health endpoint should be accessible without authentication."""

    def test_health_returns_200(self, client: TestClient):
        response = client.get("/api/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["service"] == "Intrusence"

    def test_health_has_version(self, client: TestClient):
        response = client.get("/api/health")
        assert "version" in response.json()


class TestAuthentication:
    """Login, token validation, and failure cases."""

    def test_login_success(self, client: TestClient, admin_token: str):
        # admin_token fixture already verified login works
        assert admin_token is not None
        assert len(admin_token) > 0

    def test_login_returns_user_info(self, client: TestClient, admin_token):
        response = client.post("/api/auth/login", json={
            "username": "testadmin",
            "password": TEST_PASSWORD,
        })
        data = response.json()
        assert data["token_type"] == "bearer"
        assert data["user"]["username"] == "testadmin"
        assert data["user"]["role"] == "admin"

    def test_login_wrong_password(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "testadmin",
            "password": secrets.token_urlsafe(18),
        })
        assert response.status_code == 401

    def test_login_nonexistent_user(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "nonexistent",
            "password": secrets.token_urlsafe(18),
        })
        assert response.status_code == 401

    def test_login_short_password_validation(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "testadmin",
            "password": secrets.token_hex(2),
        })
        assert response.status_code == 422  # Pydantic validation


class TestProtectedRoutes:
    """Endpoints requiring JWT should reject unauthenticated requests."""

    def test_me_without_token(self, client: TestClient):
        response = client.get("/api/auth/me")
        assert response.status_code == 401

    def test_me_with_valid_token(self, client: TestClient, admin_token: str):
        response = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["username"] == "testadmin"

    def test_me_with_invalid_token(self, client: TestClient):
        response = client.get(
            "/api/auth/me",
            headers={"Authorization": "Bearer invalid.token.here"},
        )
        assert response.status_code == 401


@pytest.mark.parametrize("path", [
    "/api/dashboard/stats", "/api/dashboard/trend", "/api/dashboard/threats",
    "/api/events", "/api/alerts",
])
def test_monitoring_routes_require_auth(client, path):
    assert client.get(path).status_code == 401


def test_alert_update_requires_auth(client):
    assert client.patch("/api/alerts/1/status", json={"status": "RESOLVED"}).status_code == 401


def test_alert_update_records_audit(client, admin_token):
    from backend.db import session
    from backend.db.models import TrafficEvent, Alert, AlertAuditLog
    with session.SessionLocal() as db:
        event = TrafficEvent(prediction="MALICIOUS", data_source="demo")
        db.add(event)
        db.flush()
        alert = Alert(event_id=event.id, status="NEW")
        db.add(alert)
        db.commit()
        alert_id = alert.id
    response = client.patch(f"/api/alerts/{alert_id}/status",
                            json={"status": "RESOLVED"},
                            headers={"Authorization": f"Bearer {admin_token}"})
    assert response.status_code == 200
    with session.SessionLocal() as db:
        log = db.query(AlertAuditLog).filter_by(alert_id=alert_id).one()
        assert (log.old_status, log.new_status) == ("NEW", "RESOLVED")
        assert log.user_id is not None
