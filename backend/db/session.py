"""
SQLAlchemy database session management.

Uses SQLite by default; swap to PostgreSQL by changing DATABASE_URL in .env.
"""

from sqlalchemy import create_engine, event, inspect
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from typing import Generator


# Will be initialised in init_db()
engine = None
SessionLocal = None
Base = declarative_base()


def init_db(database_url: str) -> None:
    """
    Create the engine, session factory, and all tables.
    Called once at application startup.
    """
    global engine, SessionLocal

    # SQLite needs check_same_thread=False for FastAPI's threaded usage
    connect_args = {}
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    engine = create_engine(
        database_url,
        connect_args=connect_args,
        echo=False,
        pool_pre_ping=True,
    )

    # Enable WAL mode and foreign keys for SQLite
    if database_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def set_sqlite_pragma(dbapi_conn, connection_record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    # Import models so Base.metadata knows about them, then create tables
    from backend.db import models as _  # noqa: F401
    Base.metadata.create_all(bind=engine)
    # create_all skips existing tables. Preserve unknown historical flags as NULL.
    with engine.begin() as conn:
        columns = inspect(conn).get_columns("traffic_events")
        if not any(c["name"] == "is_anomaly" for c in columns):
            conn.exec_driver_sql("ALTER TABLE traffic_events ADD COLUMN is_anomaly BOOLEAN")
        # Add nullable fields in place; never recreate the user's existing database.
        inspector = inspect(conn)
        alert_columns = {c["name"] for c in inspector.get_columns("alerts")}
        if "last_seen_at" not in alert_columns:
            column_type = "TIMESTAMP WITH TIME ZONE" if engine.dialect.name == "postgresql" else "DATETIME"
            conn.exec_driver_sql(f"ALTER TABLE alerts ADD COLUMN last_seen_at {column_type}")
        audit_columns = {c["name"] for c in inspector.get_columns("alert_audit_log")}
        if "note" not in audit_columns:
            conn.exec_driver_sql("ALTER TABLE alert_audit_log ADD COLUMN note TEXT")


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a DB session and closes it after the request."""
    if SessionLocal is None:
        raise RuntimeError("Database not initialised. Call init_db() first.")
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
