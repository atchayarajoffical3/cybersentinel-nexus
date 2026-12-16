
"""Generate numerical features from security events."""

import pandas as pd


def extract_ip_features(data):

    required = {"source_ip", "username", "event_type", "asset"}

    if not required.issubset(data.columns):
        raise ValueError("Required feature columns are missing.")

    features = data.groupby("source_ip").agg(
        total_events=("event_type", "count"),

        failed_logins=(
            "event_type",
            lambda values: (values == "failed_login").sum()
        ),

        successful_logins=(
            "event_type",
            lambda values: (values == "successful_login").sum()
        ),

        privilege_changes=(
            "event_type",
            lambda values: (values == "privilege_change").sum()
        ),

        data_exports=(
            "event_type",
            lambda values: (values == "data_export").sum()
        ),

        unique_users=("username", "nunique"),

        unique_assets=("asset", "nunique")
    )

    return features.fillna(0)
