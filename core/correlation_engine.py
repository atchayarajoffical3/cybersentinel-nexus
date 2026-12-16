
"""Correlate related security events."""

import pandas as pd

from core.config import CORRELATION_WINDOW_MINUTES


def correlate_events(data, window_minutes=None):

    if window_minutes is None:
        window_minutes = CORRELATION_WINDOW_MINUTES

    if window_minutes <= 0:
        raise ValueError("Time window must be positive.")

    df = data.copy().reset_index(drop=True)

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        utc=True,
        errors="coerce"
    )

    if df["timestamp"].isna().any():
        raise ValueError("Invalid timestamps in event data.")

    correlations = []

    for i in range(len(df)):

        for j in range(i + 1, len(df)):

            first = df.iloc[i]
            second = df.iloc[j]

            time_gap = abs(
                (second["timestamp"] - first["timestamp"])
                .total_seconds()
            ) / 60

            if time_gap > window_minutes:
                continue

            shared = []

            for field in ["source_ip", "username", "asset"]:

                if (
                    first[field] != "unknown"
                    and first[field] == second[field]
                ):
                    shared.append(field)

            if shared:

                correlations.append({
                    "event_a": i,
                    "event_b": j,
                    "time_gap_minutes": round(time_gap, 2),
                    "shared_attributes": ", ".join(shared),
                    "relationship_strength": len(shared)
                })

    return pd.DataFrame(
        correlations,
        columns=[
            "event_a",
            "event_b",
            "time_gap_minutes",
            "shared_attributes",
            "relationship_strength"
        ]
    )
