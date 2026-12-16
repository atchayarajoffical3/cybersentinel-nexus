
import pandas as pd

from core.rule_engine import detect_threats


def test_failed_login_activity_is_detected():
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
            "unknown_user",
            "unknown_user",
            "unknown_user"
        ],
        "event_type": [
            "failed_login",
            "failed_login",
            "failed_login"
        ],
        "asset": [
            "public-portal",
            "public-portal",
            "public-portal"
        ]
    })

    alerts = detect_threats(data)

    assert isinstance(alerts, list)
    assert len(alerts) > 0


def test_malware_activity_is_detected():
    data = pd.DataFrame({
        "timestamp": ["2026-12-16 10:00:00"],
        "source_ip": ["172.16.5.22"],
        "username": ["unknown_user"],
        "event_type": ["malware_detected"],
        "asset": ["backup-server"]
    })

    alerts = detect_threats(data)

    assert isinstance(alerts, list)
    assert len(alerts) > 0


def test_empty_data_returns_no_alerts():
    data = pd.DataFrame(columns=[
        "timestamp",
        "source_ip",
        "username",
        "event_type",
        "asset"
    ])

    alerts = detect_threats(data)

    assert isinstance(alerts, list)
    assert len(alerts) == 0
