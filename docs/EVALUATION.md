# Intrusence — ML Evaluation Methodology

## Data provenance

The demo dataset in `datasets/demo/synthetic_cicids2017.csv` is **synthetic**. It is useful for demonstrating software integration and flow replay but **does not measure real-world intrusion detection performance**.

For an independent dataset benchmark, acquire CIC-IDS2017 CSV files legitimately and put them in `datasets/raw/`. These and generated `datasets/processed/` CSVs are gitignored and must not be committed. The raw CSVs are never downloaded, deleted or changed by the project.

Run on Windows PowerShell, from the repository root:

```powershell
.\.venv\Scripts\python.exe -m backend.scripts.import_cicids
```

The import prints exact class labels/counts before cleanup and canonical supported labels/counts afterward; it reports skipped unsupported classes, rows with invalid/NaN/Inf features and exact duplicates. The entire export uses a fixed shared feature order. It fails if required feature columns are missing rather than manufacturing values. All outputs are written atomically. The importer uses a temporary SQLite SHA-256 digest index for cross-file deduplication; that index is unrelated to the Intrusence application DB.

**Known label limitation:** unsupported classes such as Heartbleed are excluded and counted, not relabelled BENIGN. Supported DoS SlowHTTPTest is normalized to the same class spelling and has a defined severity.

## Splitting, preprocessing and training

The current training pipeline uses a deterministic, stratified, per-class 80/20 random row split (seed 42). Classes with fewer than `--min-class-count` rows (default 10, minimum 2) are excluded *before* splitting and listed in the report. At least one viable BENIGN and one malicious class are mandatory.

Training-only data fit the scaler; training-only **benign** flows fit Stage 1 `sklearn.ensemble.IsolationForest` (5% assumed contamination). Stage 2 fits a Random Forest (or explicit centroid fallback) using labeled training data. The score calibration is fitted on benign training data. Neither estimator nor scaler is fitted on the held-out test rows.

```powershell
# Stop the backend and back up existing models first.
.\.venv\Scripts\python.exe -m backend.scripts.train_models --csv datasets/processed/cicids2017_clean.csv --dataset-label cicids2017
```

`--dataset-label` must be `synthetic` or `cicids2017` when an explicit `--csv` is used. The default generated demo training is automatically marked `synthetic`. The files `models/metrics.json` and `models/model_metadata.json` record this declaration; be accurate when supplying a custom CSV. **The label is user-declared provenance, not cryptographically verified proof of dataset authenticity.**

This command intentionally writes new model joblib files, regenerates the SHA-256 model manifest, and updates ML model metadata in the existing database. It does **not** delete the database or its users/events. Back up existing models and metrics before retraining. Old sklearn and NumPy bundles have compatibility requirements.

## What metrics mean

Stage 1 evaluation is **binary anomaly detection**, using `predict == -1` as positive. Its precision, recall, F1 and benign false-positive rate are reported separately. Stage 1 is not the sole gate to Stage 2; the classifier still labels all flows.

Stage 2 evaluation is **multiclass supervised attack classification**. Its saved holdout report includes accuracy, macro F1, per-class precision/recall/F1, actual-class support, BENIGN false-positive rate and a confusion matrix. A confusion matrix has *true classes in rows, predictions in columns*. The Settings heatmap is normalized by each row for color intensity; cell numbers are actual counts.

The authenticated `GET /api/ml/metrics` endpoint reads only the locally recorded `models/metrics.json`. It returns 404 if no report exists, and never substitutes simulated values. The Settings panel visibly distinguishes `synthetic`, `cicids2017` and `unverified` historical reports, and shows synthetic-data warnings next to all performance results.

## Caveats, reliability and bias

- **Random row holdouts are not independent sessions or days.** CIC-IDS2017 includes temporally correlated flows. A truly credible deployment study also needs grouped or day-separated validation, deduplication across splits, and checks for near-duplicate information leakage.
- The data may be class-imbalanced; macro F1 and per-class support are often more informative than accuracy alone. Rare classes may have unreliable one-row holdouts and are explicitly marked or excluded.
- Training and scoring on a dataset's flows does not establish resistance to evasive attacks, changing network protocols, attacker adaptation or concept drift.
- Source labels `demo`, `dataset` and `live` describe event ingestion, **not evaluation dataset provenance**. The UI uses a separate model-evaluation dataset label.
- The user's paired synthetic benchmark previously observed Stage 1 F1 falling from **0.3587** (legacy NumPy IF) to **0.2128** (sklearn IF), with corresponding recall falling from **0.2325** to **0.1261**. This is a measured regression on the synthetic holdout, not evidence of real-world performance. Do not tune the model against the final holdout.
- The old `models/metrics.json` may lack a reliable source label. Until retraining with this version, the UI must say **unverified**, not assume a real dataset.
- The model label and reported metrics may be misleading if a custom file is incorrectly declared; model distribution and authenticity are external questions.
- No automatic downloading of CIC-IDS2017 occurs. A real-world benchmark requires obtaining the authentic CSVs, evaluating the generated metrics and logging run-specific commands.

## Reproduction and verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q
cd frontend
npm run build
node --test
```

Record exact pytest results, compiler output and the generated `metrics.json` before citing any new accuracy values. Test and build success have **not** been independently verified in this README; check the latest project checkpoint.
