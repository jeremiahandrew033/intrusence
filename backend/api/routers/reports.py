"""
Reports Router — CSV export of events and alerts.
"""

import csv
import io
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from backend.db.session import get_db
from backend.db.models import TrafficEvent, Alert
from backend.utils.security import require_analyst_or_admin

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("/events/csv")
def export_events_csv(
    db: Session = Depends(get_db),
    _=Depends(require_analyst_or_admin),
    limit: int = Query(default=1000, ge=1, le=10000),
    prediction: str = Query(default=None),
):
    """Export traffic events as CSV."""
    q = db.query(TrafficEvent).order_by(TrafficEvent.timestamp.desc())
    if prediction:
        q = q.filter(TrafficEvent.prediction == prediction.upper())
    events = q.limit(limit).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "timestamp", "source_ip", "destination_ip", "source_port",
        "destination_port", "protocol", "packet_count", "byte_count",
        "prediction", "attack_type", "confidence", "risk_score",
        "severity", "data_source", "model_version",
    ])
    for e in events:
        writer.writerow([
            e.id, e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            e.source_ip, e.destination_ip, e.source_port, e.destination_port,
            e.protocol, e.packet_count, e.byte_count,
            e.prediction, e.attack_type or "", e.confidence, e.risk_score,
            e.severity, e.data_source, e.model_version or "",
        ])

    output.seek(0)
    filename = f"intrusence_events_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/alerts/csv")
def export_alerts_csv(
    db: Session = Depends(get_db),
    _=Depends(require_analyst_or_admin),
    limit: int = Query(default=500, ge=1, le=5000),
):
    """Export alerts as CSV."""
    alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(limit).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id", "event_id", "timestamp", "source_ip", "destination_ip",
        "attack_type", "severity", "confidence", "risk_score",
        "status", "description", "occurrence_count",
    ])
    for a in alerts:
        writer.writerow([
            a.id, a.event_id,
            a.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            a.source_ip, a.destination_ip,
            a.attack_type or "", a.severity, a.confidence, a.risk_score,
            a.status, (a.description or "").replace("\n", " "), a.occurrence_count,
        ])

    output.seek(0)
    filename = f"intrusence_alerts_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
