# Intrusence

A defensive network monitoring and intrusion detection project with a React SOC dashboard, FastAPI API, SQLite storage and a two-stage NumPy detection pipeline.

## Components

- Stage 1 uses an isolation forest trained on benign flows.
- Stage 2 uses a Random Forest to classify every flow. Stage 1 contributes an independent anomaly signal to risk scoring. Use `--classifier centroid` for the NumPy fallback if scikit-learn cannot load.
- The project risk score combines severity (30%), confidence (25%), anomaly (20%), frequency (15%) and asset criticality (10%). This is a project-specific score.
- Events carry a `demo`, `dataset` or `live` source label. The built-in simulator produces synthetic flows.

## Local setup

Use Python 3.12 and Node.js 22.12 or newer.

1. From the repository root, create and activate a Python virtual environment and install dependencies.

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

   On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`.

2. Copy `.env.example` to `.env`. Set `SECRET_KEY` to a generated random value. Generate one with `python -c "import secrets; print(secrets.token_urlsafe(64))"`. Keep the file private.

3. Create an administrator, train the models and start the API from the repository root.

   ```bash
   python -m backend.scripts.create_admin
   python -m backend.scripts.train_models
   python -m uvicorn backend.main:app --reload --port 8000
   ```

   Training generates the synthetic dataset if the default file is absent. To use your own labelled CSV, pass `--csv path/to/file.csv`. Metrics use a stratified holdout and are written to `models/metrics.json`, including per-class F1 and the pipeline confusion matrix. Synthetic metrics do not establish real-world detection performance.

4. In a second terminal, start the frontend.

   ```bash
   cd frontend
   npm ci
   npm run dev
   ```

Open http://127.0.0.1:5173 and sign in using the account created above. Both local frontend origins are allowed by the default backend configuration. API documentation is available at http://127.0.0.1:8000/docs.

The default SQLite filename stays ainids.db so existing users keep their accounts and events. Startup adds a nullable anomaly flag. Historical flows without a recorded flag are excluded from the Isolation Forest count.

## Verification

Run `python -m pytest` from the root and `npm run build` from `frontend`.

## Deployment notes

This is a local development project. The default SQLite database and in-memory login rate limiter are intended for a single process. Production deployment requires a managed database, shared rate limiting, TLS, secret management, migrations and operational monitoring. Model files use joblib and must only be loaded from trusted sources. Live packet capture is not included; the prediction endpoint accepts supplied flow features.
