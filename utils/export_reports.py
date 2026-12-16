
import json
import pandas as pd


def export_events_csv(data):
    """Convert event data into downloadable CSV bytes."""

    if data is None:
        data = pd.DataFrame()

    return data.to_csv(index=False).encode("utf-8")


def export_incident_json(incident, events=None, decisions=None):
    """Create a JSON incident investigation report."""

    report = {
        "project": "CyberSentinel Nexus",
        "report_type": "Incident Investigation Report",
        "incident": incident or {},
        "events": events or [],
        "analyst_decisions": decisions or [],
        "limitations": [
            "Risk scores are heuristic estimates.",
            "Anomaly detection is not proof of malicious activity.",
            "Correlated events do not prove causation.",
            "Response actions are simulated only."
        ]
    }

    return json.dumps(
        report,
        indent=4,
        default=str
    ).encode("utf-8")


def export_alerts_csv(alerts):
    """Convert alert records into downloadable CSV bytes."""

    if not alerts:
        return b""

    data = pd.DataFrame(alerts)

    return data.to_csv(index=False).encode("utf-8")
