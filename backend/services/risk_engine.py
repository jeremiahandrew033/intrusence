"""
Risk Scoring Engine for AI-NIDS.
"""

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
    weights: dict = None
) -> dict:
    """
    Calculates network risk score based on components normalized to 0-100.
    """
    if weights is None:
        weights = {
            "attack_severity": 0.30,
            "model_confidence": 0.25,
            "anomaly_score": 0.20,
            "attack_frequency": 0.15,
            "asset_criticality": 0.10
        }
    
    # Normalizations (adjust min/max bounds based on actual ML output ranges)
    norm_severity = normalize(attack_severity, 0, 10)
    norm_confidence = normalize(model_confidence, 0.0, 1.0)
    norm_anomaly = normalize(anomaly_score, 0.0, 1.0) # Inference supplies normalized 0–1 score
    norm_frequency = normalize(attack_frequency, 0, 100) # Cap at 100 freq/min
    norm_criticality = normalize(asset_criticality, 1, 5)
    
    risk_score = (
        weights["attack_severity"] * norm_severity +
        weights["model_confidence"] * norm_confidence +
        weights["anomaly_score"] * norm_anomaly +
        weights["attack_frequency"] * norm_frequency +
        weights["asset_criticality"] * norm_criticality
    )
    
    return {
        "risk_score": round(risk_score, 2),
        "components_normalized": {
            "attack_severity": round(norm_severity, 2),
            "model_confidence": round(norm_confidence, 2),
            "anomaly_score": round(norm_anomaly, 2),
            "attack_frequency": round(norm_frequency, 2),
            "asset_criticality": round(norm_criticality, 2)
        }
    }
