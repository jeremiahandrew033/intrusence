"""
Intrusence Backend — FastAPI Application Entry Point.

Starts the API server with CORS, auth, health check, and database initialisation.
"""

import sys
import logging
from pathlib import Path
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

# Ensure project root is in sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# Load .env before anything reads os.environ
load_dotenv(dotenv_path=BASE_DIR / ".env")

from backend.config.settings import get_settings
from backend.db.session import init_db, get_db
from backend.utils.security import get_current_user
from backend.services.risk_engine import DEFAULT_WEIGHTS
from backend.utils.security import configure_jwt
from backend.api.routers.auth import router as auth_router
from backend.api.routers.dashboard import router as dashboard_router
from backend.api.routers.events import events_router, alerts_router
from backend.api.routers.ml import router as ml_router
from backend.api.routers.analytics import router as analytics_router
from backend.api.routers.reports import router as reports_router

# ---- Logging ----
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
)
logger = logging.getLogger("intrusence")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown lifecycle."""
    settings = get_settings()

    # Initialise database (creates tables if missing)
    logger.info("Initialising database...")
    init_db(settings.DATABASE_URL)
    logger.info("Database ready.")

    # Configure JWT signing
    configure_jwt(
        secret_key=settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
        expire_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
    )
    logger.info("JWT configured.")

    # Load ML models (non-fatal if not yet trained)
    try:
        from backend.services.inference_engine import load_models
        loaded = load_models()
        if loaded:
            logger.info("ML models loaded successfully.")
        else:
            logger.warning("ML models not found. Run: python -m backend.scripts.train_models")
    except Exception as e:
        logger.warning(f"ML model loading skipped: {e}")

    logger.info("Intrusence backend started successfully.")

    yield  # App runs here

    logger.info("Intrusence backend shutting down.")


# ---- Application ----
app = FastAPI(
    title="Intrusence",
    description="Intrusence — Intelligent Network Security Monitoring and Intrusion Detection Platform",
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# ---- CORS ----
settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---- Routes ----
app.include_router(auth_router)
app.include_router(dashboard_router)
app.include_router(events_router)
app.include_router(alerts_router)
app.include_router(ml_router)
app.include_router(analytics_router)
app.include_router(reports_router)


@app.get("/api/health", tags=["System"])
def health_check():
    """Unauthenticated health-check endpoint."""
    return {
        "status": "healthy",
        "service": "Intrusence",
        "version": app.version,
    }


@app.get("/api/system/info", tags=["System"], dependencies=[Depends(get_current_user)])
def system_info(db=Depends(get_db)):
    from backend.services import inference_engine

    bind = db.get_bind()
    database = bind.url.database
    return {
        "db_dialect": bind.dialect.name,
        "db_filename": Path(database).name if database and bind.dialect.name == "sqlite" else None,
        "models_loaded": inference_engine.models_loaded(),
        "version": app.version,
        "risk_weights": DEFAULT_WEIGHTS,
    }
