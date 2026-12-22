"""
ML API Router — model status, single prediction, and simulation control.
"""

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from pydantic import BaseModel, Field
from pathlib import Path
from typing import Optional, Literal
import os

from backend.db.session import get_db
from backend.db import session as db_session
from backend.db.models import MLModel
from backend.utils.security import get_current_user, require_admin

router = APIRouter(prefix="/api/ml", tags=["Machine Learning"])

MODELS_DIR = Path(__file__).resolve().parent.parent.parent.parent / "models"


# ── Schemas ──────────────────────────────────────────────────────────────────

class PredictRequest(BaseModel):
    features: dict = Field(..., description="CIC-IDS2017 feature dict")
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    protocol: Optional[str] = "TCP"
    asset_criticality: float = Field(default=3.0, ge=1, le=5)
    data_source: Literal["live", "demo", "dataset"] = Field(default="dataset")


class SimulateStartRequest(BaseModel):
    class_mix: Optional[dict[str, float]] = None
    events_per_second: float = Field(default=1.0, ge=0.1, le=10.0)


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/status")
def get_ml_status(db: Session = Depends(get_db), _=Depends(get_current_user)):
    """Return loaded model status, file presence, and DB metadata."""
    from backend.services.inference_engine import models_loaded, model_load_error

    stage1_path = MODELS_DIR / "stage1_isolation_forest.joblib"
    stage2_path = MODELS_DIR / "stage2_random_forest.joblib"
    scaler_path = MODELS_DIR / "scaler.joblib"

    db_models = db.query(MLModel).filter(MLModel.is_active == True).all()

    return {
        "models_loaded": models_loaded(),
        "model_error": model_load_error(),
        "files": {
            "stage1_isolation_forest": stage1_path.exists(),
            "stage2_random_forest": stage2_path.exists(),
            "scaler": scaler_path.exists(),
        },
        "db_models": [
            {
                "id": m.id,
                "name": m.name,
                "algorithm": m.algorithm,
                "accuracy": m.accuracy,
                "macro_f1": m.macro_f1,
                "f1_score": m.f1_score,
                "precision": m.precision,
                "recall": m.recall,
                "trained_at": m.trained_at.isoformat() if m.trained_at else None,
                "is_active": m.is_active,
            }
            for m in db_models
        ],
    }


@router.post("/reload")
def reload_models(_=Depends(require_admin)):
    """Force reload of ML models from disk."""
    from backend.services.inference_engine import load_models
    ok = load_models()
    return {"success": ok, "message": "Models loaded." if ok else "Model loading failed; retrain required. Check the backend integrity logs."}


@router.post("/predict")
def predict_single(body: PredictRequest, user=Depends(get_current_user), db: Session = Depends(get_db)):
    """Run single-event inference through the full pipeline."""
    from backend.services.inference_engine import predict_for_write, write_event_to_db
    from backend.config.settings import get_settings

    from backend.services.inference_engine import models_loaded, load_models
    settings = get_settings()
    if body.data_source == "live" and (user.role != "admin" or not settings.LIVE_INGEST_ENABLED):
        raise HTTPException(status_code=403, detail="Live ingestion requires an admin and LIVE_INGEST_ENABLED=true.")
    if not models_loaded() and not load_models():
        raise HTTPException(status_code=503, detail="Models unavailable or incompatible; retrain required, then reload models.")

    result, timestamp = predict_for_write(db, settings,
        features=body.features,
        data_source=body.data_source,
        source_ip=body.source_ip,
        destination_ip=body.destination_ip,
        protocol=body.protocol,
        asset_criticality=body.asset_criticality,
    )

    event = write_event_to_db(
        db=db,
        result=result,
        timestamp=timestamp,
        alert_threshold=settings.ALERT_THRESHOLD,
        alert_dedup_window_seconds=settings.ALERT_DEDUP_WINDOW_SECONDS,
    )

    return {**result, "event_id": event.id}


@router.get("/metrics")
def get_model_metrics(_=Depends(get_current_user)):
    """Read the last recorded holdout evaluation, with explicit provenance.

    Never infer a dataset label from filenames or show placeholder performance.
    Legacy files without provenance are marked 'unverified'.
    """
    import json
    metrics_path = MODELS_DIR / "metrics.json"
    if not metrics_path.is_file():
        raise HTTPException(status_code=404, detail="No evaluation metrics yet. Train models first.")
    try:
        report = json.loads(metrics_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Evaluation metrics file is unreadable.") from exc
    if not isinstance(report, dict) or not isinstance(report.get("pipeline"), dict):
        raise HTTPException(status_code=503, detail="Evaluation metrics file is invalid.")
    label = report.get("dataset_label")
    if label not in ("synthetic", "cicids2017"):
        label = "unverified"
    return {
        **report,
        "dataset_label": label,
        "synthetic_warning": label == "synthetic",
        "provenance_warning": (
            "Synthetic benchmark; not evidence of real-world detection."
            if label == "synthetic" else
            "Dataset provenance not recorded; evaluation claims are unverified."
            if label == "unverified" else
            "CIC-IDS2017 holdout is a dataset-specific benchmark, not live deployment evidence."
        ),
    }


# ── Simulation ────────────────────────────────────────────────────────────────

@router.post("/simulate/start")
async def start_simulation(body: SimulateStartRequest, _=Depends(require_admin)):
    """Start the background traffic simulation."""
    from backend.services.inference_engine import load_models, models_loaded
    from backend.services import simulation_engine as sim
    from backend.config.settings import get_settings

    if not models_loaded():
        ok = load_models()
        if not ok:
            raise HTTPException(
                status_code=503,
                detail="ML models not loaded or incompatible; retrain required: python -m backend.scripts.train_models"
            )

    settings = get_settings()
    try:
        started = sim.start_simulation(
            db_factory=db_session.SessionLocal,
            alert_threshold=settings.ALERT_THRESHOLD,
            events_per_second=body.events_per_second,
            class_mix=body.class_mix,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail="Generate the demo CSV before replay") from exc
    if not started:
        return {"success": False, "message": "Simulation already running."}
    return {"success": True, "message": f"Simulation started at {body.events_per_second} events/sec."}


@router.post("/simulate/stop")
async def stop_simulation(_=Depends(require_admin)):
    """Stop the running simulation."""
    from backend.services import simulation_engine as sim
    stopped = sim.stop_simulation()
    return {"success": stopped, "message": "Simulation stopped." if stopped else "Simulation was not running."}


@router.get("/simulate/status")
def simulation_status(_=Depends(get_current_user)):
    """Get current simulation session stats."""
    from backend.services import simulation_engine as sim
    return sim.get_status()
