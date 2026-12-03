"""
Stage 1 tests — health check, authentication, and protected routes.

Run with:  pytest tests/ -v
"""

import os
import sys
import pytest
from fastapi.testclient import TestClient

# Ensure project root is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

# Set a valid SECRET_KEY for tests (before importing the app)
os.environ["SECRET_KEY"] = "test-secret-key-that-is-at-least-32-characters-long-for-testing"

from backend.main import app


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    """Use an isolated temporary SQLite database; never use a developer DB."""
    path = tmp_path_factory.mktemp("intrusence") / "test.db"
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("DATABASE_URL", f"sqlite:///{path.as_posix()}")
        from backend.db import session
        try:
            with TestClient(app) as c:
                yield c
        finally:
            if session.engine is not None:
                session.engine.dispose()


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
                password_hash=hash_password("testpassword123"),
                role="admin",
            )
            db.add(user)
            db.commit()
    finally:
        db.close()

    response = client.post("/api/auth/login", json={
        "username": "testadmin",
        "password": "testpassword123",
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

    def test_login_returns_user_info(self, client: TestClient, admin_token: str):
        response = client.post("/api/auth/login", json={
            "username": "testadmin",
            "password": "testpassword123",
        })
        data = response.json()
        assert data["token_type"] == "bearer"
        assert data["user"]["username"] == "testadmin"
        assert data["user"]["role"] == "admin"

    def test_login_wrong_password(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "testadmin",
            "password": "wrongpassword1",
        })
        assert response.status_code == 401

    def test_login_nonexistent_user(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "nonexistent",
            "password": "testpassword123",
        })
        assert response.status_code == 401

    def test_login_short_password_validation(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "testadmin",
            "password": "short",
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


"""Regression checks for protected routes and fail-safe detection (isolated test DB)."""
import pytest
from backend.services import inference_engine as inference


@pytest.mark.parametrize("path", ["/api/dashboard/stats", "/api/dashboard/trend", "/api/dashboard/threats", "/api/events", "/api/alerts", "/api/ml/status", "/api/analytics/summary", "/api/reports/events/csv"])
def test_protected_reads(client, path):
    assert client.get(path).status_code == 401


def test_unauthenticated_alert_update(client):
    assert client.patch("/api/alerts/1/status", json={"status": "RESOLVED"}).status_code == 401


def test_missing_models_fail_closed(monkeypatch):
    monkeypatch.setattr(inference, "_bundle", None)
    monkeypatch.setattr(inference, "load_models", lambda: False)
    with pytest.raises(inference.ModelUnavailableError):
        inference.predict_from_features({})


def test_unavailable_prediction_returns_503(client, admin_token, monkeypatch):
    monkeypatch.setattr(inference, "_bundle", None)
    monkeypatch.setattr(inference, "load_models", lambda: False)
    response = client.post("/api/ml/predict", headers={"Authorization": f"Bearer {admin_token}"}, json={"features": {}, "data_source": "demo"})
    assert response.status_code == 503


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_role_permissions(client, role):
    from backend.db import session
    from backend.db.models import User
    from backend.utils.security import hash_password
    with session.SessionLocal() as db:
        db.add(User(username=f"phase1_{role}", password_hash=hash_password("testpassword123"), role=role))
        db.commit()
    token = client.post("/api/auth/login", json={"username": f"phase1_{role}", "password": "testpassword123"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/dashboard/stats", headers=headers).status_code == 200
    assert client.post("/api/ml/reload", headers=headers).status_code == 403
    if role == "viewer":
        assert client.patch("/api/alerts/1/status", headers=headers, json={"status":"RESOLVED"}).status_code == 403
        assert client.get("/api/reports/events/csv", headers=headers).status_code == 403


def test_zero_anomaly_normalizes_to_zero():
    from backend.services.risk_engine import calculate_risk_score
    assert calculate_risk_score(0, 0, 0, 0, 1)["risk_score"] == 0


BROWSER_HEADERS = {"Origin": "http://localhost:5173", "X-Intrusence-CSRF": "1"}


def test_browser_session_csrf_and_revocation(client, admin_token, monkeypatch):
    monkeypatch.setenv("COOKIE_SECURE", "false")
    credentials = {"username": "testadmin", "password": "testpassword123"}
    assert client.post("/api/auth/session", json=credentials).status_code == 403
    login = client.post("/api/auth/session", json=credentials, headers=BROWSER_HEADERS)
    assert login.status_code == 200
    assert "access_token" not in login.json()
    assert "httponly" in login.headers["set-cookie"].lower()
    assert "samesite=strict" in login.headers["set-cookie"].lower()
    raw = login.cookies.get("intrusence_session")
    assert client.get("/api/auth/me").status_code == 200
    assert client.post("/api/auth/logout").status_code == 403
    assert client.post("/api/auth/logout", headers={**BROWSER_HEADERS, "Origin": "https://untrusted.invalid"}).status_code == 403
    assert client.post("/api/auth/logout", headers=BROWSER_HEADERS).status_code == 204
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {raw}"}).status_code == 401
    assert client.get("/api/auth/me").status_code == 401


def test_bearer_logout(client):
    login = client.post("/api/auth/login", json={"username":"testadmin","password":"testpassword123"})
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}
    assert client.post("/api/auth/logout", headers=headers).status_code == 204
    assert client.get("/api/auth/me", headers=headers).status_code == 401
