
"""Explainable heuristic risk scoring engine."""


def calculate_risk(data):

    score = 0
    reasons = []

    events = data["event_type"].tolist()

    failed = events.count("failed_login")

    if failed >= 3:
        score += 20
        reasons.append("Repeated failed logins: +20")

    if failed >= 3 and "successful_login" in events:
        score += 20
        reasons.append("Successful login after failures: +20")

    weights = {
        "privilege_change": 15,
        "mfa_disabled": 15,
        "data_export": 15,
        "malware_detected": 25
    }

    for event, weight in weights.items():

        if event in events:
            score += weight
            reasons.append(f"{event}: +{weight}")

    if "anomaly" in data.columns and data["anomaly"].sum() > 0:
        score += 10
        reasons.append("Anomaly indicator: +10")

    score = min(score, 100)

    if score >= 70:
        severity = "CRITICAL"
    elif score >= 40:
        severity = "HIGH"
    elif score >= 20:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "score": score,
        "severity": severity,
        "reasons": reasons
    }
