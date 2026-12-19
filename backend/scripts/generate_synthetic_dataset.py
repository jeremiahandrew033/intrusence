"""
Generate a synthetic CIC-IDS2017-format CSV dataset for training.

This creates statistically realistic network flow features matching the
CIC-IDS2017 schema, with correct class distributions for training both
Isolation Forest (Stage 1) and Nearest Centroid (Stage 2) models.

Run: python -m backend.scripts.generate_synthetic_dataset
"""

import sys
import numpy as np
import pandas as pd
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

OUTPUT_PATH = Path(__file__).resolve().parent.parent.parent / "datasets" / "demo" / "synthetic_cicids2017.csv"

# CIC-IDS2017 feature columns (75 features used by the model)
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

ATTACK_CLASSES = {
    "BENIGN": 4000,
    "DDoS": 800,
    "DoS Hulk": 600,
    "DoS GoldenEye": 300,
    "DoS Slowloris": 200,
    "PortScan": 500,
    "Bot": 250,
    "FTP-Patator": 150,
    "SSH-Patator": 150,
    "Infiltration": 80,
    "Web Attack-Brute Force": 120,
    "Web Attack-XSS": 80,
    "Web Attack-SQL Injection": 60,
}

rng = np.random.default_rng(42)
n_features = len(FEATURE_COLS)


def _base_flow(n: int) -> np.ndarray:
    """Generate a base feature matrix of shape (n, n_features)."""
    data = np.zeros((n, n_features))
    data[:, 0] = rng.integers(1, 65535, n)                        # Destination Port
    data[:, 1] = np.abs(rng.normal(1_000_000, 800_000, n))        # Flow Duration
    data[:, 2] = np.abs(rng.integers(1, 50, n))                    # Total Fwd Packets
    data[:, 3] = np.abs(rng.integers(0, 30, n))                    # Total Backward Packets
    data[:, 4] = np.abs(rng.normal(500, 400, n))                   # Total Length Fwd
    data[:, 5] = np.abs(rng.normal(300, 250, n))                   # Total Length Bwd
    for i in range(6, 14):
        data[:, i] = np.abs(rng.normal(200, 150, n))               # Pkt length stats
    data[:, 14] = np.abs(rng.normal(50_000, 40_000, n))            # Flow Bytes/s
    data[:, 15] = np.abs(rng.normal(10, 8, n))                     # Flow Packets/s
    for i in range(16, 30):
        data[:, i] = np.abs(rng.normal(100_000, 80_000, n))        # IAT features
    for i in range(30, 34):
        data[:, i] = rng.integers(0, 2, n)                         # Flag bits
    data[:, 34] = np.abs(rng.normal(40, 10, n))                    # Fwd Header Length
    data[:, 35] = np.abs(rng.normal(40, 10, n))                    # Bwd Header Length
    data[:, 36] = np.abs(rng.normal(5, 4, n))                      # Fwd Packets/s
    data[:, 37] = np.abs(rng.normal(3, 2, n))                      # Bwd Packets/s
    for i in range(38, 43):
        data[:, i] = np.abs(rng.normal(200, 150, n))               # Packet length stats
    for i in range(43, 51):
        data[:, i] = rng.integers(0, 2, n)                         # Flag counts
    data[:, 51] = np.abs(rng.normal(1.0, 0.5, n))                  # Down/Up Ratio
    data[:, 52] = np.abs(rng.normal(250, 200, n))                   # Average Packet Size
    data[:, 53] = np.abs(rng.normal(250, 200, n))                   # Avg Fwd Segment Size
    data[:, 54] = np.abs(rng.normal(200, 150, n))                   # Avg Bwd Segment Size
    data[:, 55] = data[:, 34].copy()                                # Fwd Header Length.1
    for i in range(56, 62):
        data[:, i] = np.abs(rng.normal(50, 40, n))                 # Bulk stats
    data[:, 62] = data[:, 2].copy()                                 # Subflow Fwd Packets
    data[:, 63] = data[:, 4].copy()                                 # Subflow Fwd Bytes
    data[:, 64] = data[:, 3].copy()                                 # Subflow Bwd Packets
    data[:, 65] = data[:, 5].copy()                                 # Subflow Bwd Bytes
    data[:, 66] = np.abs(rng.integers(0, 65535, n))                # Init_Win_bytes_forward
    data[:, 67] = np.abs(rng.integers(0, 65535, n))                # Init_Win_bytes_backward
    data[:, 68] = np.abs(rng.integers(0, 20, n))                   # act_data_pkt_fwd
    data[:, 69] = np.abs(rng.integers(8, 32, n))                   # min_seg_size_forward
    for i in range(70, n_features):
        data[:, i] = np.abs(rng.normal(500_000, 400_000, n))       # Active/Idle stats
    return data


def _generate_class(label: str, n: int) -> pd.DataFrame:
    data = _base_flow(n)

    if label == "DDoS":
        data[:, 2] = rng.integers(500, 5000, n)
        data[:, 14] = np.abs(rng.normal(1e7, 5e6, n))
        data[:, 0] = rng.choice([80, 443, 53], n)
        data[:, 1] = rng.integers(100, 50_000, n)
        data[:, 44] = np.ones(n)  # SYN

    elif label in ("DoS Hulk", "DoS GoldenEye", "DoS Slowloris"):
        data[:, 2] = rng.integers(200, 2000, n)
        data[:, 14] = np.abs(rng.normal(5e6, 2e6, n))
        data[:, 0] = np.full(n, 80)

    elif label == "PortScan":
        data[:, 0] = rng.integers(1, 65535, n)
        data[:, 2] = np.ones(n)
        data[:, 3] = np.zeros(n)
        data[:, 1] = rng.integers(10, 1000, n)
        data[:, 44] = np.ones(n)   # SYN=1
        data[:, 43] = np.ones(n)   # FIN=1

    elif label == "Bot":
        data[:, 0] = rng.choice([6667, 1080, 8080, 4444], n)
        data[:, 1] = np.abs(rng.normal(5e6, 2e6, n))
        data[:, 2] = rng.integers(10, 100, n)

    elif label in ("FTP-Patator", "SSH-Patator"):
        port = 21 if "FTP" in label else 22
        data[:, 0] = np.full(n, port)
        data[:, 2] = rng.integers(5, 20, n)
        data[:, 1] = rng.integers(100_000, 500_000, n)

    elif label == "Infiltration":
        data[:, 0] = rng.choice([443, 8443], n)
        data[:, 14] = np.abs(rng.normal(1e5, 5e4, n))
        data[:, 1] = np.abs(rng.normal(2e6, 1e6, n))

    elif label.startswith("Web Attack"):
        data[:, 0] = rng.choice([80, 443, 8080], n)
        data[:, 4] = np.abs(rng.normal(2000, 500, n))
        data[:, 2] = rng.integers(3, 15, n)

    df = pd.DataFrame(np.clip(data, 0, None), columns=FEATURE_COLS)
    df[LABEL_COL] = label
    return df


def generate_dataset() -> pd.DataFrame:
    frames = []
    for label, count in ATTACK_CLASSES.items():
        print(f"  Generating {count:>5} rows for: {label}")
        frames.append(_generate_class(label, count))
    df = pd.concat(frames, ignore_index=True)
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    return df


if __name__ == "__main__":
    print(f"Generating synthetic CIC-IDS2017 dataset → {OUTPUT_PATH}")
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    df = generate_dataset()
    df.to_csv(OUTPUT_PATH, index=False)
    print(f"Done. Shape: {df.shape}")
    print(df[LABEL_COL].value_counts().to_string())
