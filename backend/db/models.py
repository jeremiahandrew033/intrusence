"""
SQLAlchemy ORM models for Intrusence.

Tables: users, traffic_events, alerts, alert_audit_log,
        models, datasets, monitoring_sessions, reports.
"""

from sqlalchemy import (
    Column, Integer, String, Float, DateTime, Text, Boolean,
    ForeignKey, JSON, Index
)
from sqlalchemy.orm import relationship
from sqlalchemy.types import TypeDecorator
from sqlalchemy.dialects.sqlite import DATETIME
from datetime import datetime, timezone

from backend.db.session import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC now."""
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """Normalize all writes and interpret legacy naive values as UTC."""
    impl = DateTime(timezone=True)
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == "sqlite":
            # SQLite normally discards offsets. Keep its sortable legacy prefix.
            return DATETIME(storage_format=(
                "%(year)04d-%(month)02d-%(day)02d %(hour)02d:%(minute)02d:"
                "%(second)02d.%(microsecond)06d+00:00"
            ))
        return super().load_dialect_impl(dialect)

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    process_result_value = process_bind_param


class RevokedToken(Base):
    __tablename__ = "revoked_tokens"

    jti = Column(String(36), primary_key=True)
    expires_at = Column(UTCDateTime, nullable=False, index=True)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="analyst")  # "admin" or "analyst"
    created_at = Column(UTCDateTime, default=utcnow, nullable=False)


class TrafficEvent(Base):
    __tablename__ = "traffic_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(UTCDateTime, default=utcnow, nullable=False, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=True)
    packet_count = Column(Integer, nullable=True)
    byte_count = Column(Integer, nullable=True)
    is_anomaly = Column(Boolean, nullable=True)
    prediction = Column(String(20), nullable=False)        # BENIGN or MALICIOUS
    attack_type = Column(String(60), nullable=True)         # e.g. PORT_SCAN
    confidence = Column(Float, nullable=True)
    risk_score = Column(Float, default=0)
    risk_components = Column(JSON, nullable=True)           # breakdown dict
    severity = Column(String(20), nullable=True)            # LOW / MEDIUM / HIGH / CRITICAL
    data_source = Column(String(20), nullable=False)        # demo / dataset / live
    model_version = Column(String(50), nullable=True)
    session_id = Column(Integer, nullable=True)             # FK to monitoring_sessions

    alerts = relationship("Alert", back_populates="event")

    __table_args__ = (
        Index("ix_traffic_severity", "severity"),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("traffic_events.id"), nullable=False)
    timestamp = Column(UTCDateTime, default=utcnow, nullable=False, index=True)
    source_ip = Column(String(45), nullable=True)
    destination_ip = Column(String(45), nullable=True)
    protocol = Column(String(10), nullable=True)
    attack_type = Column(String(60), nullable=True)
    severity = Column(String(20), nullable=True, index=True)
    confidence = Column(Float, nullable=True)
    risk_score = Column(Float, default=0)
    description = Column(Text, nullable=True)
    status = Column(String(20), default="NEW", nullable=False, index=True)
    occurrence_count = Column(Integer, default=1)
    last_seen_at = Column(UTCDateTime, nullable=True)  # most recent matching malicious flow
    updated_by = Column(String(100), nullable=True)
    updated_at = Column(UTCDateTime, default=utcnow, onupdate=utcnow)

    event = relationship("TrafficEvent", back_populates="alerts")
    audit_logs = relationship("AlertAuditLog", back_populates="alert")


class AlertAuditLog(Base):
    __tablename__ = "alert_audit_log"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    old_status = Column(String(20), nullable=False)
    new_status = Column(String(20), nullable=False)
    note = Column(Text, nullable=True)
    timestamp = Column(UTCDateTime, default=utcnow, nullable=False)

    alert = relationship("Alert", back_populates="audit_logs")


class MLModel(Base):
    __tablename__ = "models"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    version = Column(String(50), nullable=False)
    algorithm = Column(String(50), nullable=False)
    accuracy = Column(Float, nullable=True)
    precision = Column(Float, nullable=True)
    recall = Column(Float, nullable=True)
    f1_score = Column(Float, nullable=True)
    macro_f1 = Column(Float, nullable=True)
    trained_at = Column(UTCDateTime, nullable=True)
    dataset_id = Column(Integer, nullable=True)
    is_active = Column(Boolean, default=False)


class Dataset(Base):
    __tablename__ = "datasets"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), nullable=False)
    filename = Column(String(255), nullable=False)
    records = Column(Integer, nullable=True)
    features = Column(Integer, nullable=True)
    classes = Column(Integer, nullable=True)
    class_distribution = Column(JSON, nullable=True)
    missing_values = Column(Integer, nullable=True)
    uploaded_at = Column(UTCDateTime, default=utcnow, nullable=False)
    status = Column(String(30), default="UPLOADED", nullable=False)
    # Statuses: UPLOADED / VALIDATING / PREPROCESSING / READY / FAILED


class MonitoringSession(Base):
    __tablename__ = "monitoring_sessions"

    id = Column(Integer, primary_key=True, index=True)
    mode = Column(String(20), nullable=False)               # live / simulation
    started_at = Column(UTCDateTime, default=utcnow, nullable=False)
    stopped_at = Column(UTCDateTime, nullable=True)
    packets_observed = Column(Integer, default=0)
    flows_analyzed = Column(Integer, default=0)
    attacks_detected = Column(Integer, default=0)


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    generated_at = Column(UTCDateTime, default=utcnow, nullable=False)
    period_start = Column(UTCDateTime, nullable=True)
    period_end = Column(UTCDateTime, nullable=True)
    format = Column(String(10), nullable=False)              # pdf / csv
    file_path = Column(String(500), nullable=True)
    generated_by = Column(String(100), nullable=True)
