"""
ML Pipeline — shared preprocessing for CIC-IDS2017 data.

Handles loading a CSV (real or synthetic), cleaning, feature selection,
label encoding, and train/test splitting. Used by both training scripts
and the inference engine.
"""

import numpy as np
import pandas as pd
from pathlib import Path
import joblib
import logging

logger = logging.getLogger("intrusence.ml")

# ─── Feature columns expected in the dataset ────────────────────────────────
FEATURE_COLS = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Length", "Bwd Header Length",
    "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
    "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "act_data_pkt_fwd", "min_seg_size_forward",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]

LABEL_COL = "Label"
BENIGN_LABEL = "BENIGN"

# Severity mapping for attack types (1–10 scale for risk engine)
ATTACK_SEVERITY_MAP: dict[str, int] = {
    "BENIGN": 0,
    "DDoS": 9,
    "DoS Hulk": 8,
    "DoS GoldenEye": 7,
    "DoS Slowloris": 7,
    "DoS SlowHTTPTest": 7,
    "PortScan": 4,
    "Bot": 7,
    "FTP-Patator": 5,
    "SSH-Patator": 5,
    "Infiltration": 10,
    "Web Attack-Brute Force": 6,
    "Web Attack-XSS": 5,
    "Web Attack-SQL Injection": 8,
}

MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "models"
SCALER_PATH = MODELS_DIR / "scaler.joblib"
LABEL_ENCODER_PATH = MODELS_DIR / "label_encoder.joblib"


# ─── Data Loading ────────────────────────────────────────────────────────────

def load_dataset(csv_path: str | Path) -> pd.DataFrame:
    """Load and sanitize a CIC-IDS2017-format CSV."""
    df = pd.read_csv(csv_path, low_memory=False)
    # Strip whitespace from column names (common CIC-IDS issue)
    df.columns = df.columns.str.strip()

    # Drop missing feature columns gracefully
    available = [c for c in FEATURE_COLS if c in df.columns]
    missing = set(FEATURE_COLS) - set(available)
    if missing:
        logger.warning(f"Dataset missing {len(missing)} feature columns — filling with 0: {missing}")
        for col in missing:
            df[col] = 0.0

    if LABEL_COL not in df.columns:
        raise ValueError(f"Dataset has no '{LABEL_COL}' column.")

    df = df[FEATURE_COLS + [LABEL_COL]].copy()

    # Replace inf/NaN
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.fillna(0, inplace=True)

    # Ensure float dtype for features
    for col in FEATURE_COLS:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).clip(-1e12, 1e12)

    logger.info(f"Dataset loaded: {df.shape[0]} rows, label dist:\n{df[LABEL_COL].value_counts().to_string()}")
    return df


# ─── Preprocessing ───────────────────────────────────────────────────────────

class NumpyScaler:
    def fit(self, X: np.ndarray):
        self.mean_ = np.mean(X, axis=0)
        self.scale_ = np.std(X, axis=0)
        self.scale_[self.scale_ == 0] = 1.0  # avoid division by zero
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        return (X - self.mean_) / self.scale_


def build_scaler(X: np.ndarray) -> NumpyScaler:
    """Fit and return a NumpyScaler."""
    scaler = NumpyScaler()
    scaler.fit(X)
    return scaler


def get_X_y(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """
    Extract feature matrix, binary labels (for Stage 1), and multiclass labels (for Stage 2).
    Returns: X, y_binary (0=benign, 1=malicious), y_multiclass (label strings)
    """
    X = df[FEATURE_COLS].values.astype(np.float32)
    y_str = df[LABEL_COL].astype(str).str.strip().values

    y_binary = np.where(y_str == BENIGN_LABEL, 0, 1)
    y_multiclass = y_str  # keep as strings

    return X, y_binary, y_multiclass


def preprocess_single(features: dict, scaler: NumpyScaler | None = None) -> np.ndarray:
    """
    Convert a raw feature dict (from inference endpoint) into a scaled numpy array.
    """
    def numeric(value):
        try:
            value = float(value)
            return max(-1e12, min(value, 1e12)) if np.isfinite(value) else 0.0
        except (TypeError, ValueError, OverflowError):
            return 0.0

    row = np.array([numeric(features.get(col, 0)) for col in FEATURE_COLS], dtype=np.float32)
    row = np.clip(row, -1e12, 1e12)
    row = np.nan_to_num(row, nan=0.0, posinf=0.0, neginf=0.0)

    if scaler is not None:
        row = scaler.transform(row.reshape(1, -1))[0]

    return row.reshape(1, -1)


# ─── Persistence helpers ─────────────────────────────────────────────────────

def save_scaler(scaler: NumpyScaler) -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(scaler, SCALER_PATH)
    logger.info(f"Scaler saved → {SCALER_PATH}")


# (End of file)
