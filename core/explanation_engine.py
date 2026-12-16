
"""Generate evidence-backed security explanations."""

from core.risk_engine import calculate_risk


EVENT_EXPLANATIONS = {
    "failed_login": "Failed authentication attempt observed.",
    "successful_login": "Successful authentication observed.",
    "privilege_change": "Account privilege modification observed.",
    "mfa_disabled": "Multi-factor authentication was disabled.",
    "data_export": "Data export activity was observed.",
    "malware_detected": "A malware detection event was recorded.",
    "resource_access": "A resource access event was recorded."
}


def explain_event(row):

    event_type = str(row["event_type"]).lower()

    return {
        "timestamp": str(row["timestamp"]),
        "source_ip": row["source_ip"],
        "username": row["username"],
        "asset": row["asset"],
        "event_type": event_type,
        "explanation": EVENT_EXPLANATIONS.get(
            event_type,
            "Unrecognized event type; manual investigation required."
        )
    }


def explain_incident(data):

    risk = calculate_risk(data)

    evidence = [
        explain_event(row)
        for _, row in data.iterrows()
    ]

    return {
        "risk_score": risk["score"],
        "severity": risk["severity"],
        "risk_reasons": risk["reasons"],
        "evidence_count": len(evidence),
        "evidence": evidence,
        "analyst_note": (
            "This assessment is based on observed event data "
            "and heuristic rules. Analyst verification is required."
        )
    }


def get_recommended_actions(explanation):

    severity = explanation["severity"]

    if severity == "CRITICAL":

        return [
            "Prioritize incident review.",
            "Verify affected user identity.",
            "Review privilege and authentication changes.",
            "Preserve relevant security evidence."
        ]

    if severity == "HIGH":

        return [
            "Investigate suspicious authentication activity.",
            "Review the affected assets.",
            "Verify the alert with an analyst."
        ]

    if severity == "MEDIUM":

        return [
            "Monitor related events.",
            "Review the event timeline."
        ]

    return [
        "Continue routine monitoring."
    ]
