from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime, timedelta, timezone

from backend.db.session import get_db
from backend.db.models import TrafficEvent, Alert
from backend.utils.security import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"], dependencies=[Depends(get_current_user)])

def utcnow():
    return datetime.now(timezone.utc)

@router.get("/stats")
def get_dashboard_stats(db: Session = Depends(get_db)):
    """Returns top-level stats for the dashboard."""
    # Since this is a demo/lab environment, we'll fetch stats across the entire db 
    # or the recent session. For now, all data.
    
    total_traffic = db.query(TrafficEvent).count()
    anomalies = db.query(TrafficEvent).filter(TrafficEvent.prediction == "MALICIOUS").count()
    
    # Calculate average risk score of recent malicious events (or all if few)
    recent_events = db.query(TrafficEvent).filter(TrafficEvent.risk_score > 0).order_by(TrafficEvent.timestamp.desc()).limit(100).all()
    avg_risk = sum(e.risk_score for e in recent_events) / len(recent_events) if recent_events else 0.0
    
    active_threats = db.query(Alert).filter(Alert.status.in_(["NEW", "INVESTIGATING"])).count()
    
    # Get 5 most recent threats for the feed
    feed_events = db.query(TrafficEvent).filter(TrafficEvent.prediction == "MALICIOUS").order_by(TrafficEvent.timestamp.desc()).limit(5).all()
    recent_feed = [
        {
            "id": e.id,
            "timestamp": e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": e.source_ip,
            "attack_type": e.attack_type,
            "severity": e.severity,
            "data_source": e.data_source,
            "risk_score": e.risk_score
        } for e in feed_events
    ]
    
    components = {}
    for key in ("attack_severity", "model_confidence", "anomaly_score", "attack_frequency", "asset_criticality"):
        values = [e.risk_components[key] for e in recent_events if isinstance(e.risk_components, dict) and isinstance(e.risk_components.get(key), (int, float))]
        if values:
            components[key] = round(sum(values) / len(values), 2)
    return {
        "riskComponents": components,
        "sourceCounts": dict(db.query(TrafficEvent.data_source, func.count(TrafficEvent.id)).group_by(TrafficEvent.data_source).all()),
        "totalTraffic": total_traffic,
        "anomaliesDetected": anomalies,
        "currentRiskScore": avg_risk,
        "activeThreats": active_threats,
        "recentFeed": recent_feed
    }

@router.get("/trend")
def get_dashboard_trend(db: Session = Depends(get_db)):
    """Returns anomaly score trend for the area chart."""
    # Get last 20 events with their anomaly score (mapped to risk_score for now)
    events = db.query(TrafficEvent).order_by(TrafficEvent.timestamp.desc()).limit(20).all()
    
    trend = []
    for e in reversed(events):
        trend.append({
            "time": e.timestamp.strftime("%H:%M:%S"),
            "score": e.risk_score
        })
    return trend

@router.get("/threats")
def get_dashboard_threats(db: Session = Depends(get_db)):
    """Returns threat distribution for the bar chart."""
    distribution = db.query(
        TrafficEvent.attack_type, 
        func.count(TrafficEvent.id)
    ).filter(
        TrafficEvent.prediction == "MALICIOUS",
        TrafficEvent.attack_type.isnot(None)
    ).group_by(
        TrafficEvent.attack_type
    ).all()
    
    result = []
    for attack_type, count in distribution:
        result.append({
            "name": attack_type,
            "value": count
        })
        
    # Sort descending by value
    result.sort(key=lambda x: x["value"], reverse=True)
    return result
