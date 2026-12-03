"""
Simulation Engine — replays synthetic CIC-IDS2017-like traffic through the inference pipeline.

Runs as a background asyncio task. Generates synthetic flow features that mimic
real attack patterns and feeds them through inference_engine → DB writes.

This gives the dashboard live-updating metrics without needing real network traffic.
"""

import asyncio
import logging
import random
import numpy as np
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("ainids.simulation")

# ── Simulation state ─────────────────────────────────────────────────────────
_task: Optional[asyncio.Task] = None
_running = False
_session_stats = {
    "running": False,
    "session_id": None,
    "started_at": None,
    "packets_observed": 0,
    "flows_analyzed": 0,
    "attacks_detected": 0,
    "events_per_second": 0.0,
}

# Attack profiles for simulation
ATTACK_PROFILES = [
    # (label, weight, port_range, packet_range, byte_range)
    ("BENIGN",                  60, (1024, 49151),  (5, 50),     (500, 10000)),
    ("DDoS",                     8, (80, 443),       (500, 5000), (50000, 500000)),
    ("DoS Hulk",                 5, (80, 80),        (200, 2000), (20000, 200000)),
    ("PortScan",                 7, (1, 65535),      (1, 3),      (60, 200)),
    ("Bot",                      4, (6667, 8080),    (10, 100),   (1000, 50000)),
    ("FTP-Patator",              3, (21, 21),        (5, 20),     (500, 5000)),
    ("SSH-Patator",              3, (22, 22),        (5, 20),     (500, 5000)),
    ("Infiltration",             2, (443, 8443),     (10, 80),    (1000, 20000)),
    ("Web Attack-Brute Force",   3, (80, 443),       (3, 15),     (300, 3000)),
    ("Web Attack-XSS",           2, (80, 443),       (2, 10),     (200, 2000)),
    ("Web Attack-SQL Injection",  2, (80, 443),       (3, 12),     (300, 5000)),
    ("DoS Slowloris",            1, (80, 80),        (100, 500),  (5000, 50000)),
]

# Synthetic source IP pools
INTERNAL_IPS = [f"192.168.1.{i}" for i in range(10, 60)]
EXTERNAL_IPS = [f"10.{random.randint(0,9)}.{random.randint(0,9)}.{random.randint(1,254)}" for _ in range(30)]
SERVER_IPS = ["10.0.0.5", "10.0.0.10", "10.0.0.20"]


def _random_features_for_label(label: str, port_range: tuple, packet_range: tuple, byte_range: tuple) -> dict:
    """Generate synthetic flow features for a given attack label."""
    from backend.services.ml_pipeline import FEATURE_COLS, ATTACK_SEVERITY_MAP

    fwd_packets = random.randint(*packet_range)
    bwd_packets = max(0, int(fwd_packets * random.uniform(0, 0.8)))
    duration = random.randint(1000, 5_000_000)
    fwd_bytes = random.randint(*byte_range)
    bwd_bytes = max(0, int(fwd_bytes * random.uniform(0, 0.7)))

    features = {
        "Destination Port": random.randint(*port_range),
        "Flow Duration": duration,
        "Total Fwd Packets": fwd_packets,
        "Total Backward Packets": bwd_packets,
        "Total Length of Fwd Packets": fwd_bytes,
        "Total Length of Bwd Packets": bwd_bytes,
        "Fwd Packet Length Max": fwd_bytes / max(fwd_packets, 1),
        "Fwd Packet Length Min": random.randint(20, 100),
        "Fwd Packet Length Mean": fwd_bytes / max(fwd_packets, 1),
        "Fwd Packet Length Std": random.uniform(0, 500),
        "Bwd Packet Length Max": bwd_bytes / max(bwd_packets, 1) if bwd_packets > 0 else 0,
        "Bwd Packet Length Min": random.randint(0, 100),
        "Bwd Packet Length Mean": bwd_bytes / max(bwd_packets, 1) if bwd_packets > 0 else 0,
        "Bwd Packet Length Std": random.uniform(0, 300),
        "Flow Bytes/s": (fwd_bytes + bwd_bytes) / max(duration / 1e6, 0.001),
        "Flow Packets/s": (fwd_packets + bwd_packets) / max(duration / 1e6, 0.001),
        "Flow IAT Mean": duration / max(fwd_packets + bwd_packets, 1),
        "Flow IAT Std": random.uniform(0, 100000),
        "Flow IAT Max": random.randint(1000, 1000000),
        "Flow IAT Min": random.randint(0, 1000),
        "SYN Flag Count": 1 if label in ("DDoS", "PortScan") else 0,
        "FIN Flag Count": 1 if label == "PortScan" else 0,
        "ACK Flag Count": random.randint(0, fwd_packets),
        "PSH Flag Count": random.randint(0, min(fwd_packets, 10)),
        "RST Flag Count": 1 if label in ("PortScan", "DoS Hulk") else 0,
        "Init_Win_bytes_forward": random.randint(0, 65535),
        "Init_Win_bytes_backward": random.randint(0, 65535),
        "Average Packet Size": (fwd_bytes + bwd_bytes) / max(fwd_packets + bwd_packets, 1),
        "Avg Fwd Segment Size": fwd_bytes / max(fwd_packets, 1),
        "Avg Bwd Segment Size": bwd_bytes / max(bwd_packets, 1) if bwd_packets > 0 else 0,
        "Down/Up Ratio": bwd_bytes / max(fwd_bytes, 1),
        "act_data_pkt_fwd": min(fwd_packets, random.randint(1, 20)),
        "min_seg_size_forward": random.randint(8, 32),
        "Fwd Header Length": 40,
        "Bwd Header Length": 40,
        "Fwd Header Length.1": 40,
        "Fwd Packets/s": fwd_packets / max(duration / 1e6, 0.001),
        "Bwd Packets/s": bwd_packets / max(duration / 1e6, 0.001),
    }

    # Fill remaining feature columns with 0
    for col in FEATURE_COLS:
        if col not in features:
            features[col] = 0

    return features


async def _run_simulation(db_factory, alert_threshold: int, events_per_second: float, session_id: int):
    """Main async simulation loop."""
    global _session_stats, _running

    weights = [p[1] for p in ATTACK_PROFILES]
    interval = 1.0 / events_per_second

    from backend.services.inference_engine import predict_from_features, write_event_to_db

    logger.info(f"Simulation started: {events_per_second} events/sec, session_id={session_id}")

    while _running:
        try:
            # Pick attack profile by weight
            profile = random.choices(ATTACK_PROFILES, weights=weights, k=1)[0]
            label, _, port_range, packet_range, byte_range = profile

            features = _random_features_for_label(label, port_range, packet_range, byte_range)

            src_ip = random.choice(EXTERNAL_IPS if label != "BENIGN" else INTERNAL_IPS)
            dst_ip = random.choice(SERVER_IPS)
            proto = random.choice(["TCP", "UDP", "TCP"])

            result = predict_from_features(
                features=features,
                data_source="demo",
                source_ip=src_ip,
                destination_ip=dst_ip,
                protocol=proto,
                asset_criticality=random.uniform(2, 5),
            )

            # Write to DB in a thread pool (avoid blocking event loop)
            db = db_factory()
            try:
                write_event_to_db(
                    db=db,
                    result=result,
                    packet_count=int(features.get("Total Fwd Packets", 1)),
                    byte_count=int(features.get("Total Length of Fwd Packets", 100)),
                    destination_port=int(features.get("Destination Port", 80)),
                    alert_threshold=alert_threshold,
                )
            finally:
                db.close()

            # Update stats
            _session_stats["packets_observed"] += int(features.get("Total Fwd Packets", 1))
            _session_stats["flows_analyzed"] += 1
            if result["prediction"] == "MALICIOUS":
                _session_stats["attacks_detected"] += 1

            await asyncio.sleep(interval)

        except asyncio.CancelledError:
            logger.info("Simulation task cancelled.")
            break
        except Exception:
            logger.exception("Simulation stopped after a detection or database failure")
            _session_stats["error"] = "Simulation failed; check server logs"
            break

    _running = False
    _session_stats["running"] = False
    logger.info("Simulation stopped.")


def start_simulation(db_factory, alert_threshold: int = 30, events_per_second: float = 1.0) -> bool:
    """
    Start the background simulation task.
    Returns True if started, False if already running.
    """
    global _task, _running, _session_stats

    if _running or (_task is not None and not _task.done()):
        return False

    # Create a monitoring session record
    session_id = int(datetime.now(timezone.utc).timestamp())

    _running = True
    _session_stats = {
        "running": True,
        "session_id": session_id,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "packets_observed": 0,
        "flows_analyzed": 0,
        "attacks_detected": 0,
        "events_per_second": events_per_second,
    }

    loop = asyncio.get_running_loop()
    _task = loop.create_task(
        _run_simulation(db_factory, alert_threshold, events_per_second, session_id)
    )
    return True


async def stop_simulation() -> bool:
    """Cancel and await the task on its owning event loop."""
    global _running, _task
    task = _task
    if task is None or task.done():
        _running = False
        _session_stats["running"] = False
        return False
    _running = False
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    finally:
        if _task is task:
            _task = None
            _session_stats["running"] = False
    return True


def get_status() -> dict:
    return dict(_session_stats)
