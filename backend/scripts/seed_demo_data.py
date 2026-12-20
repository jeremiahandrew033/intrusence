import os
import sys
import random
from datetime import datetime, timedelta, timezone

sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from backend.db import session as db_session
from backend.db.models import TrafficEvent, Alert, User
from backend.config.settings import get_settings
from backend.services.risk_engine import calculate_risk_score, severity_band
from backend.services.frequency import attack_frequency
from backend.utils.security import hash_password

def seed_users(db):
    pending = []
    for role in ("admin", "analyst"):
        if db.query(User).filter_by(username=role).first() is not None:
            continue
        key = f"INTRUSENCE_SEED_{role.upper()}_PASSWORD"
        password = os.environ.get(key, "")
        if len(password.strip()) < 12 or len(password.encode()) > 72:
            raise ValueError(f"Set {key} to at least 12 characters, up to 72 UTF-8 bytes.")
        pending.append(User(username=role, role=role, password_hash=hash_password(password)))
    if pending:
        db.add_all(pending)
        db.commit()


def seed_data():
    settings = get_settings()
    db_session.init_db(settings.DATABASE_URL)
    db = db_session.SessionLocal()
    
    try:
        seed_users(db)
    except Exception:
        db.close()
        raise

    # Check if already seeded
    if db.query(TrafficEvent).count() > 0:
        print("Database already contains traffic data. Skipping traffic seed.")
        db.close()
        return

    print("Seeding database with lab/synthetic data (CIC-IDS2017 classes)...")
    
    now = datetime.now(timezone.utc)
    
    attack_classes = ["DDoS", "DoS Hulk", "PortScan", "Bot", "Infiltration", "Web Attack-Brute Force"]
    
    events = []
    
    # Generate 100 historical benign events
    for i in range(100):
        timestamp = now - timedelta(minutes=100 - i)
        event = TrafficEvent(
            timestamp=timestamp,
            source_ip=f"192.168.1.{random.randint(10, 50)}",
            destination_ip="10.0.0.5",
            protocol="TCP",
            packet_count=random.randint(5, 20),
            byte_count=random.randint(500, 2000),
            prediction="BENIGN",
            attack_type=None,
            confidence=random.uniform(0.8, 0.99),
            risk_score=0,
            severity="LOW",
            data_source="demo",
            model_version="v1.0"
        )
        events.append(event)
        
    # Generate 30 historical malicious events
    for minutes in sorted(random.choices(range(1, 91), k=30), reverse=True):
        timestamp = now - timedelta(minutes=minutes)
        source = f"192.168.1.{random.randint(100, 200)}"
        atk_type = random.choice(attack_classes)
        severity_map = {"DDoS": 9, "DoS Hulk": 8, "PortScan": 4, "Bot": 7, "Infiltration": 10, "Web Attack-Brute Force": 6}
        atk_sev = severity_map[atk_type]
        
        conf = random.uniform(0.7, 0.99)
        anom = random.uniform(0.5, 1.0)
        
        risk_res = calculate_risk_score(
            attack_severity=atk_sev,
            model_confidence=conf,
            anomaly_score=anom,
            attack_frequency=attack_frequency(db, source, timestamp, settings.FREQUENCY_WINDOW_SECONDS),
            frequency_cap=settings.FREQUENCY_CAP,
            asset_criticality=4
        )
        
        event = TrafficEvent(
            timestamp=timestamp,
            source_ip=source,
            destination_ip="10.0.0.5",
            protocol="TCP",
            packet_count=random.randint(1000, 5000),
            byte_count=random.randint(50000, 200000),
            prediction="MALICIOUS",
            attack_type=atk_type,
            confidence=conf,
            risk_score=risk_res["risk_score"],
            risk_components=risk_res["risk_components"],
            severity=severity_band(risk_res["risk_score"]),
            data_source="demo",
            model_version="v1.0"
        )
        db.add(event)
        db.flush()
        
    db.add_all(events)
    db.commit()
    
    # Create Alerts for the malicious events
    malicious = db.query(TrafficEvent).filter(TrafficEvent.prediction == "MALICIOUS").all()
    for m in malicious:
        alert = Alert(
            event_id=m.id,
            timestamp=m.timestamp,
            source_ip=m.source_ip,
            destination_ip=m.destination_ip,
            attack_type=m.attack_type,
            severity=m.severity,
            confidence=m.confidence,
            risk_score=m.risk_score,
            status="NEW"
        )
        db.add(alert)
    
    db.commit()
    db.close()
    print("Database seeded successfully.")

if __name__ == "__main__":
    seed_data()
