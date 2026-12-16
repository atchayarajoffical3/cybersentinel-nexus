
import pandas as pd

from core.counterfactual_engine import analyze_counterfactuals


def test_counterfactual_returns_result():
    data = pd.DataFrame({
        "timestamp": [
            "2026-12-16 09:00:00",
            "2026-12-16 09:01:00",
            "2026-12-16 09:02:00"
        ],
        "source_ip": [
            "172.16.5.20",
            "172.16.5.20",
            "172.16.5.20"
        ],
        "username": [
            "admin",
            "admin",
            "admin"
        ],
        "event_type": [
            "failed_login",
            "privilege_change",
            "data_export"
        ],
        "asset": [
            "admin-console",
            "identity-server",
            "finance-server"
        ]
    })

    result = analyze_counterfactuals(data)

    assert isinstance(result, dict)
    assert "original" in result
    assert "comparisons" in result

    assert isinstance(result["original"], dict)
    assert "score" in result["original"]
    assert "severity" in result["original"]
    assert "reasons" in result["original"]


def test_counterfactual_comparisons_are_dataframe():
    data = pd.DataFrame({
        "timestamp": [
            "2026-12-16 09:00:00",
            "2026-12-16 09:01:00"
        ],
        "source_ip": ["172.16.5.20", "172.16.5.20"],
        "username": ["admin", "admin"],
        "event_type": ["failed_login", "data_export"],
        "asset": ["admin-console", "finance-server"]
    })

    result = analyze_counterfactuals(data)

    assert isinstance(result["comparisons"], pd.DataFrame)
