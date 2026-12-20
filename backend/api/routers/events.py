"""
Events and Alerts routers — paginated queries with filters.
"""

from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc, func
from typing import Optional

from backend.db.session import get_db
from backend.db.models import TrafficEvent, Alert, AlertAuditLog, User
from backend.utils.security import get_current_user

# ── Events ────────────────────────────────────────────────────────────────────
events_router = APIRouter(prefix="/api/events", tags=["Events"], dependencies=[Depends(get_current_user)])


@events_router.get("")
def list_events(
    db: Session = Depends(get_db),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    severity: Optional[str] = Query(default=None),
    attack_type: Optional[str] = Query(default=None),
    data_source: Optional[str] = Query(default=None),
    source_ip: Optional[str] = Query(default=None),
    prediction: Optional[str] = Query(default=None),
):
    """Paginated list of traffic events with optional filters."""
    q = db.query(TrafficEvent).order_by(desc(TrafficEvent.timestamp))

    if severity:
        q = q.filter(TrafficEvent.severity == severity.upper())
    if attack_type and attack_type != "All Types":
        q = q.filter(TrafficEvent.attack_type == attack_type)
    if data_source:
        q = q.filter(TrafficEvent.data_source == data_source.lower())
    if source_ip:
        q = q.filter(TrafficEvent.source_ip.contains(source_ip))
    if prediction:
        q = q.filter(TrafficEvent.prediction == prediction.upper())

    total = q.count()
    pages = max(1, -(-total // page_size))  # ceil div
    items = q.offset((page - 1) * page_size).limit(page_size).all()

    return {
        "total": total,
        "page": page,
        "pages": pages,
        "items": [
            {
                "id": e.id,
                "timestamp": e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "protocol": e.protocol,
                "packet_count": e.packet_count,
                "byte_count": e.byte_count,
                "prediction": e.prediction,
                "attack_type": e.attack_type,
                "confidence": e.confidence,
                "risk_score": e.risk_score,
                "risk_components": e.risk_components,
                "severity": e.severity,
                "data_source": e.data_source,
                "model_version": e.model_version,
            }
            for e in items
        ],
    }


# ── Alerts ────────────────────────────────────────────────────────────────────
alerts_router = APIRouter(prefix="/api/alerts", tags=["Alerts"], dependencies=[Depends(get_current_user)])


def _time(value):
    return value.isoformat() if value is not None else None


def _alert_dict(a: Alert) -> dict:
    return {
        "id": a.id,
        "event_id": a.event_id,
        "timestamp": _time(a.timestamp),
        "last_seen_at": _time(a.last_seen_at or a.timestamp),
        "source_ip": a.source_ip,
        "destination_ip": a.destination_ip,
        "attack_type": a.attack_type,
        "severity": a.severity,
        "confidence": a.confidence,
        "risk_score": a.risk_score,
        "status": a.status,
        "description": a.description,
        "occurrence_count": a.occurrence_count,
        "updated_by": a.updated_by,
        "updated_at": _time(a.updated_at),
    }


@alerts_router.get("")
def list_alerts(
    db: Session = Depends(get_db),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
):
    """Paginated alerts with status and severity filters."""
    q = db.query(Alert)
    if status:
        q = q.filter(Alert.status == status.upper())
    if severity:
        q = q.filter(Alert.severity == severity.upper())

    total = q.count()
    pages = max(1, -(-total // page_size))
    # Sort by the latest occurrence so active repeat attacks surface first.
    last_seen = func.coalesce(Alert.last_seen_at, Alert.timestamp)
    alerts = (q.order_by(last_seen.desc(), Alert.id.desc())
              .offset((page - 1) * page_size).limit(page_size).all())
    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "pages": pages,
        "items": [_alert_dict(a) for a in alerts],
    }


@alerts_router.get("/{alert_id}")
def get_alert_detail(alert_id: int, db: Session = Depends(get_db)):
    """Return the current representative event and all status-change notes."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    event = db.query(TrafficEvent).filter(TrafficEvent.id == alert.event_id).first()
    event_data = None
    if event is not None:
        event_data = {
            "id": event.id,
            "timestamp": _time(event.timestamp),
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "protocol": event.protocol,
            "prediction": event.prediction,
            "attack_type": event.attack_type,
            "confidence": event.confidence,
            "is_anomaly": event.is_anomaly,
            "risk_score": event.risk_score,
            "risk_components": event.risk_components,
            "severity": event.severity,
            "data_source": event.data_source,
            "session_id": event.session_id,
        }

    history = (
        db.query(AlertAuditLog, User.username)
        .outerjoin(User, User.id == AlertAuditLog.user_id)
        .filter(AlertAuditLog.alert_id == alert_id)
        .order_by(AlertAuditLog.timestamp.asc(), AlertAuditLog.id.asc())
        .all()
    )
    return {
        "alert": _alert_dict(alert),
        "event": event_data,
        "risk_components": event.risk_components if event else None,
        "audit_history": [
            {
                "id": log.id,
                "timestamp": _time(log.timestamp),
                "user_id": log.user_id,
                "username": username,
                "old_status": log.old_status,
                "new_status": log.new_status,
                "note": log.note,
            }
            for log, username in history
        ],
    }


class AlertStatusUpdate(BaseModel):
    status: str
    note: Optional[str] = None


@alerts_router.patch("/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    body: AlertStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update status, optionally recording a note even if status is unchanged."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    new_status = body.status.upper()
    valid = {"NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}
    if new_status not in valid:
        raise HTTPException(status_code=400, detail="Invalid status")

    note = (body.note or "").strip() or None
    if note is not None and len(note) > 2000:
        raise HTTPException(status_code=422, detail="Note must be at most 2000 characters")

    changed = alert.status != new_status
    if changed or note:
        db.add(AlertAuditLog(
            alert_id=alert.id,
            user_id=current_user.id,
            old_status=alert.status,
            new_status=new_status,
            note=note,
        ))
        alert.status = new_status
        alert.updated_by = current_user.username
        db.commit()

    return {"id": alert_id, "status": new_status}
