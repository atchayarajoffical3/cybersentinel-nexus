
import pandas as pd
import pytest

from core.data_validator import validate_events


def valid_events():
    return pd.DataFrame({
        "timestamp": ["2026-12-16 09:00:00"],
        "source_ip": ["192.168.1.10"],
        "username": ["analyst"],
        "event_type": ["successful_login"],
        "asset": ["workstation-01"]
    })


def test_valid_events_are_accepted():
    result = validate_events(valid_events())

    assert isinstance(result, pd.DataFrame)
    assert not result.empty


def test_required_columns_are_present():
    result = validate_events(valid_events())

    required = {
        "timestamp",
        "source_ip",
        "username",
        "event_type",
        "asset"
    }

    assert required.issubset(set(result.columns))


def test_timestamps_are_parsed():
    result = validate_events(valid_events())

    assert pd.api.types.is_datetime64_any_dtype(
        result["timestamp"]
    )


def test_missing_required_column_is_rejected():
    data = valid_events().drop(columns=["source_ip"])

    with pytest.raises((ValueError, KeyError)):
        validate_events(data)


def test_empty_dataframe_is_rejected():
    data = pd.DataFrame()

    with pytest.raises((ValueError, KeyError)):
        validate_events(data)
