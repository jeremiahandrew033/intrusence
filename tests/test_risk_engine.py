"""Regression tests for the documented Intrusence project risk score."""

import pytest

from backend.services.risk_engine import calculate_risk_score, normalize


@pytest.mark.parametrize("value, lower, upper, expected", [
    (-5, 0, 10, 0.0),
    (0, 0, 10, 0.0),
    (5, 0, 10, 50.0),
    (10, 0, 10, 100.0),
    (15, 0, 10, 100.0),
    (7, 7, 7, 0.0),
])
def test_normalize_bounds(value, lower, upper, expected):
    assert normalize(value, lower, upper) == expected


@pytest.mark.parametrize("inputs, expected", [
    ((0, 0.0, -1.0, 0, 1), 0.0),
    ((5, 0.5, 0.0, 50, 3), 50.0),
    ((10, 1.0, 1.0, 100, 5), 100.0),
    ((-5, -0.5, -2.0, -10, 0), 0.0),
    ((20, 2.0, 2.0, 200, 10), 100.0),
])
def test_default_risk_score_bounds(inputs, expected):
    result = calculate_risk_score(*inputs)
    assert result["risk_score"] == expected
    assert len(result["components_normalized"]) == 5
    assert all(0 <= value <= 100 for value in result["components_normalized"].values())


def test_documented_weighted_formula():
    result = calculate_risk_score(8, 0.6, -0.5, 40, 5)
    assert result["components_normalized"] == {
        "attack_severity": 80.0,
        "model_confidence": 60.0,
        "anomaly_score": 25.0,
        "attack_frequency": 40.0,
        "asset_criticality": 100.0,
    }
    # 0.30*80 + 0.25*60 + 0.20*25 + 0.15*40 + 0.10*100
    assert result["risk_score"] == pytest.approx(60.0)
