"""
Simulation Engine — replays synthetic CIC-IDS2017-like traffic through the inference pipeline.

Runs as a background asyncio task. Generates synthetic flow features that mimic
real attack patterns and feeds them through inference_engine → DB writes.

This gives the dashboard live-updating metrics without needing real network traffic.
"""

import asyncio
import logging
import random
from math import isfinite
from backend.db.models import MonitoringSession
from backend.scripts.train_models import SYNTHETIC_CSV, split_indices
from backend.services.ml_pipeline import FEATURE_COLS, LABEL_COL, load_dataset
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("intrusence.simulation")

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

_db_factory = None

DEFAULT_MIX = {
    "BENIGN": 60, "DDoS": 8, "DoS Hulk": 4, "DoS GoldenEye": 1,
    "DoS Slowloris": 1, "PortScan": 7, "Bot": 4, "FTP-Patator": 3,
    "SSH-Patator": 3, "Infiltration": 2, "Web Attack-Brute Force": 3,
    "Web Attack-XSS": 2, "Web Attack-SQL Injection": 2,
}

# Synthetic source IP pools
INTERNAL_IPS = [f"192.168.1.{i}" for i in range(10, 60)]
EXTERNAL_IPS = [f"10.{random.randint(0,9)}.{random.randint(0,9)}.{random.randint(1,254)}" for _ in range(30)]
SERVER_IPS = ["10.0.0.5", "10.0.0.10", "10.0.0.20"]


def replay_sampler(class_mix=None, rng=None):
    """Sample with replacement from the demo holdout. Labels never enter inference."""
    mix = DEFAULT_MIX if class_mix is None else class_mix
    if (not mix or set(mix) - DEFAULT_MIX.keys()
            or any(w < 0 or not isfinite(w) for w in mix.values())
            or not 0 < sum(mix.values()) < float("inf")):
        raise ValueError("Use known demo classes and finite nonnegative weights with a positive total")
    df = load_dataset(SYNTHETIC_CSV)
    labels = df[LABEL_COL].astype(str).str.strip().to_numpy()
    _, held = split_indices(labels)
    pools = {label: [] for label, weight in mix.items() if weight}
    for i in held:
        if labels[i] in pools:
            pools[labels[i]].append(i)
    if any(not rows for rows in pools.values()):
        raise ValueError("Requested class missing from demo holdout")
    rng = rng or random.Random()
    classes = list(pools)
    weights = [mix[label] for label in classes]
    features = df[FEATURE_COLS]

    def sample():
        label = rng.choices(classes, weights=weights)[0]
        return label, features.iloc[rng.choice(pools[label])].to_dict()

    return sample


async def _run_simulation(db_factory, alert_threshold: int, events_per_second: float, session_id: int, sample):
    """Main async simulation loop."""
    global _session_stats

    interval = 1.0 / events_per_second

    from backend.services.inference_engine import predict_for_write, write_event_to_db
    from backend.config.settings import get_settings
    settings = get_settings()

    logger.info(f"Simulation started: {events_per_second} events/sec, session_id={session_id}")

    while _running:
        try:
            label, features = sample()
            packets = int(features["Total Fwd Packets"] + features["Total Backward Packets"])
            size = int(features["Total Length of Fwd Packets"] + features["Total Length of Bwd Packets"])

            src_ip = random.choice(EXTERNAL_IPS if label != "BENIGN" else INTERNAL_IPS)
            dst_ip = random.choice(SERVER_IPS)
            proto = random.choice(["TCP", "UDP", "TCP"])

            with db_factory() as db:
                result, timestamp = predict_for_write(db, settings,
                    features=features,
                    data_source="demo",
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    protocol=proto,
                    asset_criticality=random.uniform(2, 5),
                )
                write_event_to_db(
                    db=db,
                    result=result,
                    timestamp=timestamp,
                    packet_count=packets,
                    byte_count=size,
                    session_id=session_id,
                    destination_port=int(features.get("Destination Port", 80)),
                    alert_threshold=alert_threshold,
                    alert_dedup_window_seconds=settings.ALERT_DEDUP_WINDOW_SECONDS,
                )

            # Update stats
            _session_stats["packets_observed"] += packets
            _session_stats["flows_analyzed"] += 1
            if result["prediction"] == "MALICIOUS":
                _session_stats["attacks_detected"] += 1

            await asyncio.sleep(interval)

        except asyncio.CancelledError:
            logger.info("Simulation task cancelled.")
            break
        except Exception as e:
            logger.error(f"Simulation error: {e}", exc_info=True)
            await asyncio.sleep(1)

    if _task is asyncio.current_task():
        stop_simulation()


def start_simulation(db_factory, alert_threshold: int = 30, events_per_second: float = 1.0, class_mix=None) -> bool:
    """
    Start the background simulation task.
    Returns True if started, False if already running.
    """
    global _task, _running, _session_stats, _db_factory

    if _running:
        return False

    loop = asyncio.get_running_loop()
    sample = replay_sampler(class_mix)

    if db_factory is None:
        raise RuntimeError("Database not initialized")
    started = datetime.now(timezone.utc)
    with db_factory() as db:
        row = MonitoringSession(mode="simulation", started_at=started)
        db.add(row)
        db.flush()
        session_id = row.id
        db.commit()
    _db_factory = db_factory
    _running = True
    _session_stats = {
        "running": True,
        "session_id": session_id,
        "started_at": started.isoformat(),
        "packets_observed": 0,
        "flows_analyzed": 0,
        "attacks_detected": 0,
        "events_per_second": events_per_second,
    }

    _task = loop.create_task(
        _run_simulation(db_factory, alert_threshold, events_per_second, session_id, sample)
    )
    return True


def stop_simulation() -> bool:
    """Stop the simulation. Returns True if it was running."""
    global _running, _task

    if not _running:
        return False

    with _db_factory() as db:
        row = db.get(MonitoringSession, _session_stats["session_id"])
        row.stopped_at = datetime.now(timezone.utc)
        for field in ("flows_analyzed", "attacks_detected", "packets_observed"):
            setattr(row, field, _session_stats[field])
        db.commit()
    _running = False
    if _task and not _task.done() and _task is not asyncio.current_task():
        _task.cancel()
    _task = None
    _session_stats["running"] = False
    return True


def get_status() -> dict:
    return dict(_session_stats)
