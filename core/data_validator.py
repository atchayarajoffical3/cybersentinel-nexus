
"""Validate incoming security event data."""

import pandas as pd

from core.config import REQUIRED_COLUMNS, MAX_UPLOAD_ROWS


def validate_events(data):

    if not isinstance(data, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame.")

    if data.empty:
        raise ValueError("Dataset is empty.")

    if len(data) > MAX_UPLOAD_ROWS:
        raise ValueError("Dataset exceeds maximum row limit.")

    missing = [
        column for column in REQUIRED_COLUMNS
        if column not in data.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required columns: {missing}"
        )

    result = data[REQUIRED_COLUMNS].copy()

    for column in ["source_ip", "username", "event_type", "asset"]:
        result[column] = (
            result[column]
            .fillna("unknown")
            .astype(str)
            .str.strip()
        )

    result["event_type"] = result["event_type"].str.lower()

    result["timestamp"] = pd.to_datetime(
        result["timestamp"],
        errors="coerce",
        utc=True
    )

    if result["timestamp"].isna().any():
        raise ValueError("Invalid timestamp found.")

    return result.sort_values(
        "timestamp"
    ).reset_index(drop=True)
