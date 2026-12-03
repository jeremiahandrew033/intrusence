"""Exercise the first-admin CLI against an isolated database."""
from backend.scripts import create_admin
from backend.db import session
from backend.db.models import User
from backend.utils.security import verify_password


def test_create_admin_initializes_session(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-not-for-production-at-least-32-chars")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'admin.db').as_posix()}")
    monkeypatch.setattr("builtins.input", lambda _: "testadmincli")
    monkeypatch.setattr(create_admin.getpass, "getpass", lambda _: "test-password-123")
    # Preserve the global factory used by other tests.
    monkeypatch.setattr(session, "engine", None)
    monkeypatch.setattr(session, "SessionLocal", None)
    try:
        create_admin.main()
        with session.SessionLocal() as db:
            user = db.query(User).filter_by(username="testadmincli").one()
            assert user.role == "admin"
            assert verify_password("test-password-123", user.password_hash)
    finally:
        if session.engine is not None:
            session.engine.dispose()
