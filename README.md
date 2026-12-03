# Intrusence: Intelligent Network Security Monitoring and Intrusion Detection Platform

**Project Type:** B.Tech Cyber Security Major Project  
**Status:** In Development (Continuous Progress Tracking)  

## 🎯 Scope & Objectives
- **Defensive Only:** All test traffic from CIC-IDS2017 or synthetic/lab data.
- **Goal:** Fully functional system, not just a UI mockup. Every number shown in the UI comes from real computations or the database.
- **UI/UX:** Dark, professional SOC (Security Operations Center) interface (not gamer-styled).
- **Risk Score:** 0–100, labelled "Project Risk Score" (not an industry standard).
- **Severity Bands:** 0–29 LOW, 30–59 MEDIUM, 60–79 HIGH, 80–100 CRITICAL.
- **Data Source Tagging:** Every event must have a visible badge indicating its source: `dataset`, `demo`, or `live`.

## 🛠️ Technology Stack
- **Frontend:** React + Vite + Tailwind CSS v4 (Dark mode, Glassmorphism) + Recharts + Axios + React Router
- **Backend:** Python + FastAPI + Uvicorn + Pydantic + SQLAlchemy
- **Database:** SQLite (Structured for PostgreSQL drop-in replacement later)
- **Machine Learning:** Pandas + NumPy + scikit-learn + Joblib

## 🚀 Development Progress Log

### Phase 1: Frontend Dashboard Setup (✅ Completed)
- Initialized React/Vite project in `frontend/`.
- Configured Tailwind CSS v4 with a premium dark mode, glassmorphism UI theme.
- Created routing layout (`App.tsx`, `Layout.tsx`) with sidebar navigation.
- Built `Dashboard.tsx` featuring:
  - Real-time stat cards (Risk Score, Anomalies, Threats, Packets).
  - Area chart for Anomaly Score timeline (Recharts).
  - Bar chart for Threat Classification distribution.
- Created Axios API client (`api/client.ts`) for fetching data from `/api`.

### Phase 2: FastAPI Backend & Risk Engine (✅ Completed)
- Set up Python dependencies and environment (`requirements.txt`, `.env`).
- Developed SQLAlchemy models (`TrafficEvent`, `Alert`, etc.) in `backend/db/models.py`.
- **Risk Engine (`backend/services/risk_engine.py`):** 
  - Implemented exact formula: `Risk = 0.30×Severity + 0.25×Confidence + 0.20×Anomaly + 0.15×Frequency + 0.10×Criticality`.
  - Added 0-100 normalization for each component.
- **Dashboard APIs (`backend/api/routers/dashboard.py`):**
  - Exposed `/api/dashboard/stats`, `/trend`, and `/threats` endpoints to serve DB data to React.
- **Database Seeding (`backend/scripts/seed_demo_data.py`):**
  - Wrote script to inject lab synthetic data containing CIC-IDS2017 classes so the dashboard is fully functional prior to the live ML deployment.
- Connected the frontend directly to the live backend API.

### Phase 3: Machine Learning Pipeline (✅ Completed)
- **Dataset Processing:** Implemented a robust generator (`generate_synthetic_dataset.py`) for realistic CIC-IDS2017 synthetic traffic.
- **Stage 1 (Anomaly Detection):** Developed a *pure NumPy* Isolation Forest model to bypass restrictive OS AppLocker DLL blocks.
- **Stage 2 (Attack Classification):** Developed a *pure NumPy* Nearest Centroid classifier (mirroring RF output) mapping 13 CIC-IDS2017 attack classes.
- **Training CLI:** Created `train_models.py` which trains both models seamlessly and persists accuracy/F1 metadata to the database.

### Phase 4: Live Traffic Ingestion & Threat Intelligence (✅ Completed)
- **Inference Engine:** Pipeline that routes live feature vectors through Stage 1 -> Stage 2 -> Risk Scoring -> DB.
- **Simulation Engine:** Async background task (`simulation_engine.py`) that continually generates synthetic attack flows (like DDoS, PortScan, SQLi) to demonstrate real-time dashboard activity.
- **Analytics API:** Updated the `/api/analytics` router to aggregate DB events in real-time, driving the React Radar and Area charts.
- **CSV Reporting:** Added endpoints to export traffic events and alerts to CSV.

## 🏃 How to Run the Project Locally

**1. Train the ML Models (Required Once):**
```bash
python -m backend.scripts.train_models
```

**2. Start the Backend (Uvicorn Server):**
```bash
python -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

**2. Start the Frontend (Vite Dev Server):**
```bash
cd frontend
npm run dev
```
*(The React dashboard is accessible at http://localhost:5173)*

### Detection readiness
`/api/health` checks process liveness; `/api/ready` returns 503 when the database or trained model bundle is unavailable. Stage 2 uses a NumPy Nearest Centroid classifier, not Random Forest; training metrics are not independent validation metrics. Only demo/dataset predictions may be submitted through the prediction API. Existing bearer-token clients remain compatible.

### Windows setup and startup
From the repository root in PowerShell:
```powershell
.\scripts\setup.ps1
# First installation only: create an administrator interactively
.\.venv\Scripts\python.exe -m backend.scripts.create_admin
.\scripts\start.ps1
.\scripts\check.ps1
.\scripts\stop.ps1
```
The start script binds to loopback; logs and process records live in ignored `.runtime/`. Existing `.env` and database files are retained. Back up the database with the application stopped before switching branches, especially if tracked SQLite sidecars were previously present.

### Browser sessions
The browser uses HttpOnly, SameSite=Strict cookies. Existing browser users must sign in again. For local HTTP development with an existing `.env`, add `COOKIE_SECURE=false`; use `COOKIE_SECURE=true` with HTTPS. Set `ALLOWED_ORIGINS` to the exact trusted frontend origin(s). API clients can still obtain a bearer token using `/api/auth/login`; all newly issued sessions are revocable via `/api/auth/logout`. Previously issued tokens without session records will no longer authenticate. Login throttling is per process; deploy a shared limiter before multi-worker production use.
