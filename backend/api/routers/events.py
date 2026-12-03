"""
Events and Alerts routers — paginated queries with filters.
"""

from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel
from typing import Literal
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import Optional

from backend.db.session import get_db
from backend.db.models import TrafficEvent, Alert, AlertAuditLog, User
from backend.utils.security import get_current_user, require_analyst_or_admin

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
                "severity": e.severity,
                "data_source": e.data_source,
                "model_version": e.model_version,
            }
            for e in items
        ],
    }


# ── Alerts ────────────────────────────────────────────────────────────────────
alerts_router = APIRouter(prefix="/api/alerts", tags=["Alerts"], dependencies=[Depends(get_current_user)])


@alerts_router.get("")
def list_alerts(
    db: Session = Depends(get_db),
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
):
    """List alerts with optional status/severity filter."""
    q = db.query(Alert).order_by(desc(Alert.timestamp))
    if status:
        q = q.filter(Alert.status == status.upper())
    if severity:
        q = q.filter(Alert.severity == severity.upper())

    alerts = q.all()
    return [
        {
            "id": a.id,
            "event_id": a.event_id,
            "timestamp": a.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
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
            "updated_at": a.updated_at.strftime("%Y-%m-%d %H:%M:%S") if a.updated_at else None,
        }
        for a in alerts
    ]


class AlertStatusUpdate(BaseModel):
    status: Literal["NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]


@alerts_router.patch("/{alert_id}/status")
def update_alert_status(alert_id: int, body: AlertStatusUpdate,
                        db: Session = Depends(get_db),
                        user: User = Depends(require_analyst_or_admin)):
    """Record status and actor atomically; repeated requests are no-ops."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    old_status = alert.status
    if old_status == body.status:
        return {"id": alert_id, "status": old_status}
    try:
        # Compare-and-set prevents lost updates and contradictory audit records.
        updated = db.query(Alert).filter(Alert.id == alert_id, Alert.status == old_status).update(
            {Alert.status: body.status, Alert.updated_by: user.username,
             Alert.updated_at: datetime.now(timezone.utc)}, synchronize_session=False)
        if updated != 1:
            raise HTTPException(status_code=409, detail="Alert changed; refresh and retry")
        db.add(AlertAuditLog(alert_id=alert_id, user_id=user.id,
                             old_status=old_status, new_status=body.status))
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {"id": alert_id, "status": body.status}


@alerts_router.get("/{alert_id}/history")
def alert_history(alert_id: int, db: Session = Depends(get_db),
                  user: User = Depends(require_analyst_or_admin)):
    if db.get(Alert, alert_id) is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    rows = db.query(AlertAuditLog).filter_by(alert_id=alert_id).order_by(AlertAuditLog.id.desc()).limit(100).all()
    return [{"user_id": row.user_id, "old_status": row.old_status,
             "new_status": row.new_status, "timestamp": row.timestamp.isoformat()} for row in rows]
