"""
Analytics Router — live statistical endpoints for the Analytics page.

Replaces hardcoded frontend demo data with real DB-computed metrics.
"""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func, case
from datetime import datetime, timedelta, timezone

from backend.db.session import get_db
from backend.db.models import TrafficEvent, Alert
from backend.utils.security import get_current_user

router = APIRouter(prefix="/api/analytics", tags=["Analytics"])


@router.get("/threat-distribution")
def threat_distribution(db: Session = Depends(get_db), _=Depends(get_current_user)):
    """Attack class distribution — for pie chart."""
    rows = (
        db.query(TrafficEvent.attack_type, func.count(TrafficEvent.id))
        .filter(
            TrafficEvent.prediction == "MALICIOUS",
            TrafficEvent.attack_type.isnot(None),
        )
        .group_by(TrafficEvent.attack_type)
        .order_by(func.count(TrafficEvent.id).desc())
        .all()
    )
    return [{"name": r[0], "value": r[1]} for r in rows]


@router.get("/hourly")
def hourly_traffic(db: Session = Depends(get_db), _=Depends(get_current_user)):
    """
    24-hour traffic volume: benign vs malicious per hour.
    Returns last 24 hours of data bucketed by hour.
    """
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)

    events = (
        db.query(TrafficEvent)
        .filter(TrafficEvent.timestamp >= since)
        .all()
    )

    # Bucket into hours
    buckets: dict[str, dict] = {}
    for i in range(24):
        hour_dt = now - timedelta(hours=23 - i)
        key = hour_dt.strftime("%H:00")
        buckets[key] = {"hour": key, "benign": 0, "malicious": 0, "risk": 0, "_risk_sum": 0, "_risk_n": 0}

    for e in events:
        # Make timestamp timezone-aware if naive
        ts = e.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        key = ts.strftime("%H:00")
        if key in buckets:
            if e.prediction == "BENIGN":
                buckets[key]["benign"] += 1
            else:
                buckets[key]["malicious"] += 1
            buckets[key]["_risk_sum"] += e.risk_score
            buckets[key]["_risk_n"] += 1

    result = []
    for key in sorted(buckets):
        b = buckets[key]
        b["risk"] = round(b["_risk_sum"] / b["_risk_n"], 1) if b["_risk_n"] > 0 else 0
        del b["_risk_sum"], b["_risk_n"]
        result.append(b)

    return result


@router.get("/severity-trend")
def severity_trend(db: Session = Depends(get_db), _=Depends(get_current_user)):
    """
    Severity distribution over the last 8 hours (1-hour buckets).
    Returns stacked data: {time, critical, high, medium, low}.
    """
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=8)

    events = (
        db.query(TrafficEvent)
        .filter(TrafficEvent.timestamp >= since)
        .all()
    )

    buckets: dict[str, dict] = {}
    for i in range(8):
        hour_dt = now - timedelta(hours=7 - i)
        key = hour_dt.strftime("%H:00")
        buckets[key] = {"time": key, "critical": 0, "high": 0, "medium": 0, "low": 0}

    for e in events:
        ts = e.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        key = ts.strftime("%H:00")
        if key in buckets:
            sev = (e.severity or "LOW").upper()
            if sev == "CRITICAL":
                buckets[key]["critical"] += 1
            elif sev == "HIGH":
                buckets[key]["high"] += 1
            elif sev == "MEDIUM":
                buckets[key]["medium"] += 1
            else:
                buckets[key]["low"] += 1

    return [buckets[k] for k in sorted(buckets)]


@router.get("/radar")
def radar_coverage(db: Session = Depends(get_db), _=Depends(get_current_user)):
    """
    Per-attack-type detection coverage for radar chart.
    Normalizes counts to 0–100 scale relative to the max.
    """
    rows = (
        db.query(TrafficEvent.attack_type, func.count(TrafficEvent.id))
        .filter(
            TrafficEvent.prediction == "MALICIOUS",
            TrafficEvent.attack_type.isnot(None),
        )
        .group_by(TrafficEvent.attack_type)
        .all()
    )

    if not rows:
        return []

    counts = {r[0]: r[1] for r in rows}
    max_count = max(counts.values(), default=1)

    # Map to radar-friendly categories
    CATEGORY_MAP = {
        "DDoS": "DDoS",
        "DoS Hulk": "DoS",
        "DoS GoldenEye": "DoS",
        "DoS Slowloris": "DoS",
        "PortScan": "PortScan",
        "Bot": "Bot",
        "FTP-Patator": "Brute Force",
        "SSH-Patator": "Brute Force",
        "Web Attack-Brute Force": "Web Attack",
        "Web Attack-XSS": "Web Attack",
        "Web Attack-SQL Injection": "Web Attack",
        "Infiltration": "Infiltration",
    }

    merged: dict[str, int] = {}
    for attack, count in counts.items():
        category = CATEGORY_MAP.get(attack, attack)
        merged[category] = merged.get(category, 0) + count

    max_merged = max(merged.values(), default=1)
    return [
        {"subject": cat, "A": round(cnt / max_merged * 100)}
        for cat, cnt in sorted(merged.items(), key=lambda x: -x[1])
    ]


@router.get("/summary")
def analytics_summary(db: Session = Depends(get_db), _=Depends(get_current_user)):
    """High-level summary stats for the analytics page header."""
    total = db.query(TrafficEvent).count()
    malicious = db.query(TrafficEvent).filter(TrafficEvent.prediction == "MALICIOUS").count()
    benign = total - malicious
    detection_rate = round(malicious / total * 100, 1) if total > 0 else 0.0

    avg_risk = db.query(func.avg(TrafficEvent.risk_score)).filter(
        TrafficEvent.prediction == "MALICIOUS"
    ).scalar() or 0.0

    return {
        "total_events": total,
        "benign": benign,
        "malicious": malicious,
        "detection_rate": detection_rate,
        "avg_risk_score": round(float(avg_risk), 1),
    }
