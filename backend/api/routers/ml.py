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
from backend.utils.security import get_current_user, require_admin, require_analyst_or_admin

router = APIRouter(prefix="/api/ml", tags=["Machine Learning"])

MODELS_DIR = Path(__file__).resolve().parent.parent.parent.parent / "models"


# ── Schemas ──────────────────────────────────────────────────────────────────

class PredictRequest(BaseModel):
    features: dict = Field(..., description="CIC-IDS2017 feature dict")
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    protocol: Optional[str] = "TCP"
    asset_criticality: float = Field(default=3.0, ge=1, le=5)
    data_source: Literal["demo", "dataset"] = "demo"


class SimulateStartRequest(BaseModel):
    events_per_second: float = Field(default=1.0, ge=0.1, le=10.0)


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/status")
def get_ml_status(db: Session = Depends(get_db), _=Depends(get_current_user)):
    """Return loaded model status, file presence, and DB metadata."""
    from backend.services.inference_engine import models_loaded

    stage1_path = MODELS_DIR / "stage1_isolation_forest.joblib"
    stage2_path = MODELS_DIR / "stage2_random_forest.joblib"
    scaler_path = MODELS_DIR / "scaler.joblib"

    db_models = db.query(MLModel).filter(MLModel.is_active == True).all()

    return {
        "models_loaded": models_loaded(),
        "stage2_algorithm": "Nearest Centroid (NumPy)",
        "metrics_scope": "training / in-sample; not independent validation",
        "files": {
            "stage1_isolation_forest": stage1_path.exists(),
            "stage2_random_forest": stage2_path.exists(),
            "scaler": scaler_path.exists(),
        },
        "db_models": [
            {
                "id": m.id,
                "name": m.name,
                "algorithm": "Nearest Centroid (NumPy)" if m.algorithm == "RandomForestClassifier" else m.algorithm,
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
    return {"success": ok, "message": "Models loaded." if ok else "Model files not found. Run train_models.py first."}


@router.post("/predict")
def predict_single(body: PredictRequest, _=Depends(require_analyst_or_admin), db: Session = Depends(get_db)):
    """Run single-event inference through the full pipeline."""
    from backend.services.inference_engine import predict_from_features, write_event_to_db, ModelUnavailableError
    from backend.config.settings import get_settings

    try:
        result = predict_from_features(
            features=body.features,
            data_source=body.data_source,
            source_ip=body.source_ip,
            destination_ip=body.destination_ip,
            protocol=body.protocol,
            asset_criticality=body.asset_criticality,
        )
    except ModelUnavailableError:
        raise HTTPException(status_code=503, detail="Detection engine unavailable")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    settings = get_settings()
    event = write_event_to_db(
        db=db,
        result=result,
        alert_threshold=settings.ALERT_THRESHOLD,
    )

    return {**result, "event_id": event.id}


# ── Simulation ────────────────────────────────────────────────────────────────

@router.post("/simulate/start")
async def start_simulation(body: SimulateStartRequest, _=Depends(require_analyst_or_admin)):
    """Start the background traffic simulation."""
    from backend.services.inference_engine import load_models, models_loaded
    from backend.services import simulation_engine as sim
    from backend.config.settings import get_settings

    if not models_loaded():
        ok = load_models()
        if not ok:
            raise HTTPException(
                status_code=503,
                detail="ML models not loaded. Run: python -m backend.scripts.train_models"
            )

    settings = get_settings()
    if db_session.SessionLocal is None:
        raise HTTPException(status_code=503, detail="Database unavailable")
    started = sim.start_simulation(
        db_factory=db_session.SessionLocal,
        alert_threshold=settings.ALERT_THRESHOLD,
        events_per_second=body.events_per_second,
    )
    if not started:
        return {"success": False, "message": "Simulation already running."}
    return {"success": True, "message": f"Simulation started at {body.events_per_second} events/sec."}


@router.post("/simulate/stop")
async def stop_simulation(_=Depends(require_analyst_or_admin)):
    """Stop the running simulation."""
    from backend.services import simulation_engine as sim
    stopped = await sim.stop_simulation()
    return {"success": stopped, "message": "Simulation stopped." if stopped else "Simulation was not running."}


@router.get("/simulate/status")
def simulation_status(_=Depends(get_current_user)):
    """Get current simulation session stats."""
    from backend.services import simulation_engine as sim
    return sim.get_status()
