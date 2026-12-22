"""Replay tests train only in pytest's private temporary directory."""
import asyncio
import json
from collections import Counter, defaultdict
import os
from pathlib import Path
import random
import secrets
import shutil
import subprocess
import sys

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.db.models import MonitoringSession, TrafficEvent
from backend.db.session import Base
from backend.services import inference_engine as inference, simulation_engine as sim
from backend.services import ml_pipeline as pipeline
from backend.services import stage1_isolation_forest as s1, stage2_random_forest as s2


@pytest.fixture(scope="module")
def replay(tmp_path_factory):
    root = tmp_path_factory.mktemp("replay")
    shutil.copytree(Path(__file__).resolve().parents[1] / "backend", root / "backend",
                    ignore=shutil.ignore_patterns("__pycache__", ".env", "*.db*"))
    env = dict(os.environ, DATABASE_URL="sqlite:///fixture.db", SECRET_KEY=secrets.token_urlsafe(48))
    subprocess.run([sys.executable, "-m", "backend.scripts.train_models"],
                   cwd=root, env=env, check=True, stdout=subprocess.DEVNULL)
    # Default demo training must carry provenance into both generated metadata files.
    report = json.loads((root / "models" / "metrics.json").read_text(encoding="utf-8"))
    metadata = json.loads((root / "models" / "model_metadata.json").read_text(encoding="utf-8"))
    assert report["dataset_label"] == metadata["dataset_label"] == "synthetic"
    assert report["pipeline"]["per_class"] and "benign_false_positive_rate" in report["pipeline"]
    with pytest.MonkeyPatch.context() as patch:
        for module, key in [(pipeline, "SCALER_PATH"), (s1, "MODEL_PATH"),
                            (s2, "MODEL_PATH"), (s2, "ENCODER_PATH")]:
            patch.setattr(module, key, root / "models" / getattr(module, key).name)
        patch.setattr(sim, "SYNTHETIC_CSV", root / "datasets/demo/synthetic_cicids2017.csv")
        for key in ("_bundle", "_models_loaded"):
            patch.setattr(inference, key, getattr(inference, key))
        assert inference.load_models()
        yield


def test_replay_500(replay):
    sample = sim.replay_sampler(rng=random.Random(42))
    counts = defaultdict(Counter)
    severity = Counter()
    for _ in range(500):
        label, features = sample()
        assert set(features) == set(pipeline.FEATURE_COLS)
        result = inference.predict_from_features(features, data_source="demo")
        counts[label][result["attack_type"] or "BENIGN"] += 1
        severity[result["severity"]] += 1
    print("\nIntended | Total | Predicted counts")
    for label, row in sorted(counts.items()):
        print(label, sum(row.values()), dict(row), sep=" | ")
    print("Severity", dict(severity))
    assert set(counts) == set(sim.DEFAULT_MIX)
    for label in ("DDoS", "PortScan", "FTP-Patator", "SSH-Patator"):
        assert counts[label][label] / sum(counts[label].values()) >= 0.8, label
    benign = counts["BENIGN"]
    assert 250 <= sum(benign.values()) <= 350
    assert 1 - benign["BENIGN"] / sum(benign.values()) <= 0.1
    assert severity["HIGH"] + severity["CRITICAL"] > 0


def test_holdout_only(replay):
    df = pipeline.load_dataset(sim.SYNTHETIC_CSV)
    train, held = sim.split_indices(df.Label.to_numpy())
    assert set(train).isdisjoint(held)
    assert len(train) + len(held) == len(df)
    expected = set(df.iloc[held]["Flow Duration"])
    sample = sim.replay_sampler({"DDoS": 1, "BENIGN": 0})
    for _ in range(25):
        label, features = sample()
        assert label == "DDoS" and features["Flow Duration"] in expected


@pytest.mark.parametrize("mix", [{}, {"invalid": 1}, {"BENIGN": -1}, {"DDoS": 0}])
def test_invalid_mix(mix):
    with pytest.raises(ValueError):
        sim.replay_sampler(mix)


def test_session_lifecycle(replay, monkeypatch):
    monkeypatch.setenv("SECRET_KEY", secrets.token_urlsafe(48))
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(sim, "_session_stats", sim.get_status())
    monkeypatch.setattr(sim, "_db_factory", None)

    async def run():
        for label in ("DDoS", "BENIGN"):
            assert sim.start_simulation(factory, events_per_second=10, class_mix={label: 1})
            try:
                assert not sim.start_simulation(factory)
                await asyncio.sleep(0)
                status = sim.get_status()
                assert status["running"] and status["flows_analyzed"] > 0
            finally:
                assert sim.stop_simulation()
            assert not sim.stop_simulation()
            with factory() as db:
                row = db.get(MonitoringSession, status["session_id"])
                events = db.query(TrafficEvent).filter_by(session_id=row.id).all()
                assert row.mode == "simulation" and row.stopped_at >= row.started_at
                assert row.flows_analyzed == len(events) == status["flows_analyzed"]
                assert row.packets_observed == sum(e.packet_count for e in events) > 0
                assert row.attacks_detected == sum(e.prediction == "MALICIOUS" for e in events)
                assert all(e.data_source == "demo" for e in events)
        await asyncio.sleep(0)
        assert not sim.get_status()["running"]
        with factory() as db:
            assert db.query(MonitoringSession).count() == 2

    asyncio.run(run())


def test_simulation_api(replay, monkeypatch, tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from backend.api.routers import ml

    engine = create_engine("sqlite:///" + (tmp_path / "api.db").as_posix())
    Base.metadata.create_all(engine)
    monkeypatch.setattr(ml.db_session, "SessionLocal", sessionmaker(bind=engine))
    monkeypatch.setenv("SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setattr(sim, "_session_stats", sim.get_status())
    monkeypatch.setattr(sim, "_db_factory", None)
    app = FastAPI()
    app.include_router(ml.router)
    from backend.db.models import User
    ml_user = User(role="admin")
    app.dependency_overrides[ml.get_current_user] = lambda: ml_user
    path = "/api/ml/simulate/"
    with TestClient(app) as client:
        assert client.post(path + "start", json={"class_mix": {}}).status_code == 422
        with monkeypatch.context() as missing:
            missing.setattr(sim, "SYNTHETIC_CSV", tmp_path / "missing.csv")
            assert client.post(path + "start", json={}).status_code == 503
        start = client.post(path + "start", json={"class_mix": {"PortScan": 1}}).json()
        try:
            assert set(start) == {"success", "message"} and start["success"]
            status = client.get(path + "status").json()
            assert set(status) == {"running", "session_id", "started_at", "flows_analyzed",
                                   "attacks_detected", "packets_observed", "events_per_second"}
            assert status["running"]
        finally:
            stop = client.post(path + "stop").json()
        assert set(stop) == {"success", "message"} and stop["success"]
        assert not client.get(path + "status").json()["running"]
    engine.dispose()
