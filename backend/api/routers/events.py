"""
Events and Alerts routers — paginated queries with filters.
"""

from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc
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
    status: str


@alerts_router.patch("/{alert_id}/status")
def update_alert_status(alert_id: int, body: AlertStatusUpdate, db: Session = Depends(get_db),
                        current_user: User = Depends(get_current_user)):
    """Update alert status (NEW / INVESTIGATING / RESOLVED / FALSE_POSITIVE)."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="Alert not found")
    
    new_status = body.status.upper()
    valid = {"NEW", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}
    if new_status not in valid:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of: {valid}")
    
    if alert.status != new_status:
        db.add(AlertAuditLog(alert_id=alert.id, user_id=current_user.id,
                             old_status=alert.status, new_status=new_status))
        alert.status = new_status
        alert.updated_by = current_user.username
        db.commit()
    return {"id": alert_id, "status": new_status}
