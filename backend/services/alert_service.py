"""Create or deduplicate alerts for persisted malicious events.

The most recently observed occurrence is tracked separately from analyst actions.
This service is invoked inside the event write transaction, before db.commit().
"""
from datetime import timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.db.models import Alert, TrafficEvent

OPEN_STATUSES = ("NEW", "INVESTIGATING")
SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _description(event: TrafficEvent) -> str:
    confidence = (event.confidence or 0) * 100
    return (
        f"{event.attack_type or 'Unknown'} detected from {event.source_ip or 'unknown'} "
        f"with {confidence:.1f}% confidence. "
        f"Risk score: {event.risk_score or 0}/100."
    )


def upsert_alert_for_event(
    db: Session,
    event: TrafficEvent,
    threshold: float = 30,
    window_seconds: int = 300,
) -> Alert | None:
    """Fold a malicious event into the newest matching open alert.

    Repeat events increment occurrence_count, even if their risk is below the
    new-alert threshold. A fresh alert requires risk >= threshold. Closed alerts
    are never reopened implicitly. Missing IP/attack type cannot be deduplicated.
    """
    if event.prediction != "MALICIOUS":
        return None
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")

    prior = None
    if event.source_ip and event.source_ip.strip() and event.attack_type:
        last_seen = func.coalesce(Alert.last_seen_at, Alert.timestamp)
        prior = (
            db.query(Alert)
            .filter(
                Alert.source_ip == event.source_ip,
                Alert.attack_type == event.attack_type,
                Alert.status.in_(OPEN_STATUSES),
                last_seen >= event.timestamp - timedelta(seconds=window_seconds),
                last_seen <= event.timestamp,
            )
            .order_by(last_seen.desc(), Alert.id.desc())
            .first()
        )

    if prior is not None:
        prior.occurrence_count = (prior.occurrence_count or 1) + 1
        prior.last_seen_at = event.timestamp
        previous_score = float(prior.risk_score or 0)
        next_score = float(event.risk_score or 0)
        severity_increased = SEVERITY_RANK.get(event.severity or "LOW", 0) > SEVERITY_RANK.get(prior.severity or "LOW", 0)
        if next_score > previous_score or severity_increased:
            # Keep a representative highest-impact event and its risk breakdown.
            prior.event_id = event.id
            prior.confidence = event.confidence
            prior.destination_ip = event.destination_ip
            prior.protocol = event.protocol
            prior.description = _description(event)
        prior.risk_score = max(previous_score, next_score)
        if severity_increased:
            prior.severity = event.severity
        db.add(prior)
        return prior

    if float(event.risk_score or 0) < threshold:
        return None

    alert = Alert(
        event_id=event.id,
        timestamp=event.timestamp,
        last_seen_at=event.timestamp,
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
        protocol=event.protocol,
        attack_type=event.attack_type,
        severity=event.severity,
        confidence=event.confidence,
        risk_score=event.risk_score,
        description=_description(event),
        status="NEW",
        occurrence_count=1,
    )
    db.add(alert)
    return alert
