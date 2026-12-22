# Intrusence

A defensive network monitoring and intrusion detection project with a React SOC dashboard, FastAPI API, SQLite storage and a two-stage ML intrusion detection pipeline.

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

   Training generates the synthetic dataset if the default file is absent. To use your own labelled CSV, pass `--csv path/to/file.csv --dataset-label synthetic|cicids2017` with the truthful label. Metrics use a stratified holdout and are written to `models/metrics.json`, including per-class F1 and the pipeline confusion matrix. Synthetic metrics do not establish real-world detection performance.

4. In a second terminal, start the frontend.

   ```bash
   cd frontend
   npm ci
   npm run dev
   ```

Open http://127.0.0.1:5173 and sign in using the account created above. Both local frontend origins are allowed by the default backend configuration. API documentation is available at http://127.0.0.1:8000/docs.

The default SQLite filename stays ainids.db so existing users keep their accounts and events. Startup adds a nullable anomaly flag. Historical flows without a recorded flag are excluded from the Isolation Forest count.

## Run on Windows

### Repair a missing Python package

If pytest stops during collection with `ModuleNotFoundError: No module named 'passlib'` (or another dependency), the command may be using a different Python interpreter from `.venv`. The project already declares `passlib[bcrypt]==1.7.4` in `requirements.txt`. Run the repair script to install all declared packages into **this project's `.venv`** and check the exact import:

```powershell
Set-Location D:\Intrusence-Fixed
.\scripts\repair-env.ps1 -RunTests
```

This script checks the venv Python and pip, installs requirements, verifies key imports and `pip check`, then optionally runs the full test suite under the same interpreter. It does **not** create/recreate the virtual environment, change `.env`, touch `ainids.db`, or retrain/overwrite models. Use `-RunTests` to run pytest, or omit it to repair dependencies only. To run pytest manually without needing to activate `.venv`:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

If PowerShell blocks `.ps1` scripts, use `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that terminal only.


Use **Windows PowerShell 5.1 or PowerShell 7**, Python 3.12, Node.js 22.12+ and a checkout containing the `scripts` directory. Run the scripts from the repository root or invoke them by full path.

First-time prerequisites (do not overwrite an existing `.env` or database):

```powershell
Set-Location D:\Intrusence-Fixed
# Only if you have NOT already created a virtual environment:
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Only if .env does not exist:
Copy-Item .env.example .env
# Edit .env: SECRET_KEY must be a random value of at least 32 characters.
# Generate a secret without exposing it to Git:
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(64))"

Set-Location frontend
npm ci
Set-Location ..
```

**Preserve `ainids.db`, `.env`, `models/` and any model backups.** The scripts never delete, reset, or recreate an existing database. `start.ps1` refuses to run when its configured SQLite file is missing, so it cannot accidentally create a fresh empty database in the wrong working directory. To initialize a *brand-new installation* intentionally, follow **Local setup** above before using `start.ps1`. If your `DATABASE_URL` points to an external database, the scripts use a read-only query for the user/admin count and will not create its schema.

```powershell
# Start both servers in the background:
.\scripts\start.ps1

# Check ports, backend health, DB/user counts, model status and recent logs:
.\scripts\check.ps1
# No model-status authentication prompt:
.\scripts\check.ps1 -NoLogin

# Stop only tracked processes launched by start.ps1:
.\scripts\stop.ps1
```

`start.ps1` checks the virtual environment, `.env` / `SECRET_KEY`, Node/Vite dependencies, existing database and admin count. It verifies all four model artifacts against `models/MANIFEST.json`; if they are missing or inconsistent, it offers **optional** training. Training overwrites model artifacts, so keep backups and use the correct training dataset/options. If no administrator exists, it offers the existing interactive `python -m backend.scripts.create_admin` command. Use `-NonInteractive` to fail without interactive prompts. The backend binds only to `127.0.0.1:8000` and Vite to `127.0.0.1:5173`. The script refuses to take over an occupied port, waits up to 30 seconds for both HTTP endpoints, and reports errors without killing unrelated processes.

Process IDs **and process creation timestamps** are saved to `logs/backend.pid` and `logs/frontend.pid`. `stop.ps1` only stops the exact processes matching those files, and refuses to stop a reused/stale PID. Logs are written to `logs/backend.log` (Python/Uvicorn error/log stream) and `logs/frontend.log` (Vite output); supplementary streams are in `logs/backend.stdout.log` and `logs/frontend.stderr.log`. `check.ps1` shows the last 20 lines of each. The Python and Node processes are started directly (not as recursive development watchers), so stopping their recorded PIDs is sufficient. You can launch `start.ps1` again after `stop.ps1`.

If running PowerShell scripts is blocked by execution policy, change the **current terminal process only** (not machine-wide policy):

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\start.ps1
```

If Windows cannot find Python or Node.js, install them, open a new terminal and verify `.\.venv\Scripts\python.exe --version` and `node --version`. If port 8000 or 5173 is occupied, find the owner with `Get-NetTCPConnection -LocalPort 8000,5173 -State Listen | Select-Object LocalPort,OwningProcess`. Stop only processes you own; `stop.ps1` does not terminate unrelated port owners.

After startup:

- Dashboard: http://127.0.0.1:5173
- Health: http://127.0.0.1:8000/api/health
- API docs: http://127.0.0.1:8000/docs

**Authentication for model status:** `check.ps1` asks whether to log in; when accepted, it prompts for credentials (password hidden), uses `POST /api/auth/login`, then calls the protected `GET /api/ml/status`. It does not print or save your password or access token.

## Security upgrade

- Stop the API before updating. Preserve the existing database and private .env. Startup creates the revoked_tokens table, so the database must allow table creation. Sign in again after upgrading. Old JWTs lack a session ID (jti). An authenticated POST to /api/auth/logout revokes that token across restarts. An offline logout only clears browser storage.
- Back up existing model files separately before training. Run `python -m backend.scripts.train_models` with the original CSV and classifier options, or deploy the four trusted joblib files with their original models/MANIFEST.json. The default training dataset is synthetic. Missing or mismatched manifests disable inference and simulation. The SHA-256 manifest checks file integrity only. Protect it separately from unauthorized writes and never accept untrusted joblib files.
- POST /api/ml/predict defaults to dataset. Send demo explicitly for synthetic inputs. Only administrators can submit live flows and only with LIVE_INGEST_ENABLED=true. Restart the API after changing settings. Simulation start and stop require an admin. Authenticated analysts can still view status.
- The optional demo seeder reads INTRUSENCE_SEED_ADMIN_PASSWORD and INTRUSENCE_SEED_ANALYST_PASSWORD from the process environment for missing usernames only. Use distinct passwords of at least 12 characters excluding surrounding whitespace and at most 72 UTF-8 bytes. Clear the variables after use. Rotate existing demo credentials separately if they used the previous defaults. The seeder never changes existing accounts.
- SQLite timestamps now include a UTC offset. Existing naive values are read as UTC without rewriting rows. Update direct SQL consumers that assume offset-free strings. The ORM returns aware datetimes, so compare them with UTC-aware values.

## Risk scoring

The weights and minimum scores for each band come from backend/config/risk_config.json. Restart after changes. FREQUENCY_WINDOW_SECONDS defaults to 60 and FREQUENCY_CAP to 20 prior malicious events per window. The count uses the same source IP across all data sources, excludes the current flow, and is zero for missing IPs. Each contribution is rounded to cents before summing. The anomaly input uses the engine scale of -1 to 1.

POST /api/ml/predict and GET /api/events return risk_score alongside risk_components. Each component contains raw, normalized, weight and contribution. Historical rows retain their original flat values or null. SQLite accepts fractional scores in existing integer-affinity columns. For an existing PostgreSQL deployment migrate both traffic_events.risk_score and alerts.risk_score to double precision before upgrading.

## Alert deduplication and triage

When a **MALICIOUS** event is written, Intrusence searches for the most recent open alert (status `NEW` or `INVESTIGATING`) with the **same source IP and attack type** and an occurrence within `ALERT_DEDUP_WINDOW_SECONDS` (default **300 seconds**). An existing match gains one `occurrence_count`, its `last_seen_at` moves forward, and its risk/severity escalate only when higher. The representative `event_id` points to the higher-impact event so the detail view can display its risk components. A repeat below `ALERT_THRESHOLD` still increases an existing alert; a *new* alert requires the risk threshold. An event without a source IP is never deduplicated. Closed alerts (`RESOLVED`, `FALSE_POSITIVE`) are not reopened.

```env
ALERT_DEDUP_WINDOW_SECONDS=300
```

Set the variable in your private `.env` if a different window is needed; restart the backend to reload settings. The dedup window is measured from the **last malicious occurrence**, not from the time an analyst updated the alert status. Events themselves remain in `traffic_events`; only the associated alert record is reused.

Alert endpoints (all require authentication):

- `GET /api/alerts?page=1&page_size=10&status=NEW&severity=HIGH`: returns `{items, total, page, page_size, pages}`; page size may be 1–100 and filters are optional.
- `GET /api/alerts/{id}`: returns `{alert, event, risk_components, audit_history}`, including every status or note entry with its author username and timestamp.
- `PATCH /api/alerts/{id}/status` with `{"status":"INVESTIGATING","note":"Reviewing source IP"}`: saves a status-change audit entry. A note with unchanged status also creates an audit entry; an empty unchanged-status request does not.

The Alerts page displays true server-side pagination, occurrence totals, the highest-impact event's risk breakdown and a chronological audit timeline. Failed updates remain errors; the frontend does not invent local results.

**Upgrade safety:** During the normal `init_db` startup, two *nullable columns* are added in place if absent: `alerts.last_seen_at` and `alert_audit_log.note`. Existing rows, users, events, alerts and audit entries are preserved. Historical alerts use their original `timestamp` until another matching event arrives. Back up your existing `ainids.db` before upgrading. For other database engines, test the additive schema migration in a staging environment. The development implementation assumes a single backend writer; concurrent multi-process ingestion needs database-level coordination to make deduplication atomic.

## Stage 1: sklearn Isolation Forest upgrade and reproducible comparison

Stage 1 now uses `sklearn.ensemble.IsolationForest` instead of the custom `NumpyIsolationForest`. It still trains **only on benign training flows**, with 100 estimators, a 256-row maximum subsample, contamination 0.05, and deterministic `random_state=42`. The public function names stay `train`, `load_model`, `predict_anomaly_score` and `is_anomaly`. Stage 2 and the endpoint contracts are unchanged.

**0–100 anomaly score:** For the *benign training* flows, compute `raw = -IsolationForest.decision_function(X)`, where higher raw values mean more anomalous. Save the 1st and 99th percentiles of raw in the model bundle as `low` and `high`. For a new flow, use `clip(100 * (raw - low) / (high - low), 0, 100)`. If the training percentiles are identical, use a small symmetric epsilon interval. This mapping is monotonic, has fixed calibration per trained model, and is **not** a probability. `is_anomaly` continues to use sklearn's `predict(X) == -1` threshold; there is no implicit threshold on 0–100 display scores. Because the scale changes from the previous NumPy detector, post-upgrade risk scores are not directly comparable with historical risk scores.

**Model upgrade:** Old saved `stage1_isolation_forest.joblib` bundles cannot load with this code. The backend fails closed, reports **retrain required**, and never silently treats the old artifact as a new sklearn model. Back up the four trusted joblib files and `models/MANIFEST.json` first. Then, with the same dataset CSV and classifier options you previously used:

```powershell
# Use the project's .venv and stop the running backend before retraining.
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m backend.scripts.train_models
# OR for a custom CSV:
# .\.venv\Scripts\python.exe -m backend.scripts.train_models --csv .\datasets\your_original.csv --dataset-label cicids2017
```

Training writes a new sklearn model, four-file SHA-256 manifest and holdout metrics; it preserves the database and existing users/events (only ML model metadata is updated). The versions are pinned to the user's tested Windows environment: `pandas==3.1.2`, `numpy==2.5.5`, `scikit-learn==1.10.0`, `joblib==1.6.0`.

**Before vs. after Stage 1 metrics on the *same* holdout:** This dedicated benchmark trains the archived original NumPy detector in memory and the new sklearn detector in a temporary directory. It does **not** replace any production models or change the database.

```powershell
.\.venv\Scripts\python.exe -m backend.scripts.compare_stage1
# For a custom labelled dataset:
# .\.venv\Scripts\python.exe -m backend.scripts.compare_stage1 --csv .\datasets\your_original.csv
```

It prints both models' precision, recall and F1 (plus deltas) using the same train/test split and preprocessing. Because the synthetic generator is not real traffic, these scores describe only the selected dataset. Without executing this benchmark on the actual dataset, numerical before/after results must not be invented. `train_models` also records prior `models/metrics.json` Stage 1 numbers alongside the new ones when available, but those historical metrics are **not** a validated paired experiment unless their dataset and split match.

New API regression tests use temporary SQLite databases and temporary model artifacts. They cover event filters/pagination, analytics empty/populated states, event and alert CSV exports, dashboard statistics, and the genuine two-model inference path, as well as legacy-model rejection and score calibration:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pytest tests/api/test_data_endpoints.py tests/test_stage1_sklearn.py -q
```

## Real-dataset evaluation (Phase 7)

Synthetic evaluation is labelled **synthetic**. It is not a live deployment claim. For a real, independently obtained CIC-IDS2017 CSV bundle, place CSV files under `datasets/raw/` (ignored by Git). The importer only reads those files and produces `datasets/processed/cicids2017_clean.csv`, also ignored by Git:

```powershell
.\.venv\Scripts\python.exe -m backend.scripts.import_cicids
# Inspect input class counts, excluded labels, invalid numeric rows and duplicates removed.
```

The importer normalizes case, whitespace, punctuation and supported attack spelling variants; drops invalid NaN/infinite features, unsupported labels and exact duplicates, and prints before/after class counts. It writes through a temporary file and does not overwrite an existing processed CSV without `--force`. Original files are never deleted or edited. CIC-IDS2017 files are not distributed in this repository.

Training now requires a truthful dataset label when `--csv` is supplied:

```powershell
# Back up models/ before training. This DOES replace trained models and updates ML model metadata.
.\.venv\Scripts\python.exe -m backend.scripts.train_models --csv datasets/processed/cicids2017_clean.csv --dataset-label cicids2017

# Existing synthetic-data training without --csv remains valid and labels itself synthetic:
.\.venv\Scripts\python.exe -m backend.scripts.train_models
```

Classes with fewer than 10 rows are excluded **before splitting** (change via `--min-class-count N`, minimum 2); their names/counts are reported. Training aborts if no viable benign or malicious class remains or unsupported labels are present. The scaler and models are fitted only on the 80% training split. `models/metrics.json` and `models/model_metadata.json` record the dataset label, original filename, exclusions and evaluation information. Both files stay local and gitignored; no existing DB columns or user/event records are changed. Existing `MLModel` metadata rows are versioned in the DB as before.

Authenticated `GET /api/ml/metrics` reads the latest `models/metrics.json`. The Settings page displays its actual holdout precision, recall, F1, class support, benign false-positive rate and confusion matrix. Unlabeled old reports are marked **unverified**; missing reports return 404, not invented metrics. **Synthetic** reports display a prominent warning. All model accuracy claims in this section display their dataset label.

See [docs/EVALUATION.md](docs/EVALUATION.md) for methodology, data provenance and limitations. Validate after merging:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
cd frontend
npm run build
node --test
```

## Verification

Run `python -m pytest` from the root and `npm run build` from `frontend`. The alert workflow regression suite is `python -m pytest tests/test_alert_workflow.py -q`.

## Deployment notes

This is a local development project. The default SQLite database and in-memory login rate limiter are intended for a single process. Production deployment requires a managed database, shared rate limiting, TLS, secret management, migrations and operational monitoring. Model files use joblib and must only be loaded from trusted sources. Live packet capture is not included; the prediction endpoint accepts supplied flow features.
