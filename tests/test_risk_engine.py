
import pandas as pd

from core.risk_engine import calculate_risk


def test_risk_result_has_required_fields():
    data = pd.DataFrame({
        "timestamp": ["2026-12-16 09:00:00"],
        "source_ip": ["172.16.5.20"],
        "username": ["admin"],
        "event_type": ["successful_login"],
        "asset": ["admin-console"]
    })

    result = calculate_risk(data)

    assert isinstance(result, dict)
    assert "score" in result
    assert "severity" in result
    assert "reasons" in result


def test_risk_score_is_within_valid_range():
    data = pd.DataFrame({
        "timestamp": ["2026-12-16 10:00:00"],
        "source_ip": ["172.16.5.20"],
        "username": ["admin"],
        "event_type": ["malware_detected"],
        "asset": ["admin-console"]
    })

    result = calculate_risk(data)

    assert 0 <= result["score"] <= 100


def test_risk_reasons_are_a_list():
    data = pd.DataFrame({
        "timestamp": ["2026-12-16 10:00:00"],
        "source_ip": ["172.16.5.20"],
        "username": ["admin"],
        "event_type": ["privilege_change"],
        "asset": ["identity-server"]
    })

    result = calculate_risk(data)

    assert isinstance(result["reasons"], list)
