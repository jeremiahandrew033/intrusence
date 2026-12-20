"""Count prior malicious flows without grouping missing source addresses."""
from datetime import timedelta

from backend.db.models import TrafficEvent


def attack_frequency(db, source_ip, now, window_seconds=60):
    if not source_ip or not source_ip.strip():
        return 0
    return db.query(TrafficEvent.id).filter(
        TrafficEvent.source_ip == source_ip,
        TrafficEvent.prediction == "MALICIOUS",
        TrafficEvent.timestamp > now - timedelta(seconds=window_seconds),
        TrafficEvent.timestamp <= now,
    ).count()
