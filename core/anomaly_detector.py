
"""Unsupervised anomaly detection for security events."""

from sklearn.ensemble import IsolationForest

from core.feature_engineering import extract_ip_features


def detect_anomalies(data):

    features = extract_ip_features(data)

    if len(features) < 5:
        return {
            "status": "insufficient_data",
            "message": "At least five distinct IP groups are required.",
            "features": features,
            "anomalous_ips": []
        }

    model = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=42
    )

    predictions = model.fit_predict(features)

    features = features.copy()

    features["anomaly"] = (
        predictions == -1
    ).astype(int)

    anomalous_ips = features[
        features["anomaly"] == 1
    ].index.tolist()

    return {
        "status": "success",
        "features": features,
        "anomalous_ips": anomalous_ips,
        "model": model
    }
