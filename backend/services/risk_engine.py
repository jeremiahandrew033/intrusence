"""
Risk Scoring Engine for Intrusence.
"""

import json
from pathlib import Path

_CONFIG = json.loads((Path(__file__).resolve().parents[1] / "config/risk_config.json").read_text(encoding="utf-8"))
DEFAULT_WEIGHTS = _CONFIG["risk_weights"]
THRESHOLDS = _CONFIG["severity_thresholds"]


def severity_band(score):
    return max((level for level, minimum in THRESHOLDS.items() if score >= minimum),
               key=THRESHOLDS.get)


def normalize(value: float, min_val: float, max_val: float) -> float:
    if max_val == min_val:
        return 0.0
    val = (value - min_val) / (max_val - min_val) * 100
    return max(0.0, min(val, 100.0))

def calculate_risk_score(
    attack_severity: float,  # e.g. 0-10 based on threat type
    model_confidence: float, # e.g. 0.0-1.0
    anomaly_score: float,    # e.g. -0.5 to 0.5 (from Isolation Forest)
    attack_frequency: float, # e.g. occurrences in last min
    asset_criticality: float, # e.g. 1-5
    weights: dict = None,
    frequency_cap: int = 20
) -> dict:
    """
    Calculates network risk score based on components normalized to 0-100.
    """
    if weights is None:
        weights = DEFAULT_WEIGHTS
    
    if frequency_cap <= 0:
        raise ValueError("frequency_cap must be positive")
    inputs = {
        "attack_severity": (attack_severity, 0, 10),
        "model_confidence": (model_confidence, 0, 1),
        "anomaly_score": (anomaly_score, -1, 1),
        "attack_frequency": (attack_frequency, 0, frequency_cap),
        "asset_criticality": (asset_criticality, 1, 5),
    }
    components = {}
    for key, (raw, low, high) in inputs.items():
        normalized = round(normalize(raw, low, high), 6)
        components[key] = {
            "raw": raw, "normalized": normalized, "weight": weights[key],
            "contribution": round(normalized * weights[key], 2),
        }
    return {
        "risk_score": round(sum(c["contribution"] for c in components.values()), 2),
        "risk_components": components,
        "components_normalized": {k: c["normalized"] for k, c in components.items()},
    }
