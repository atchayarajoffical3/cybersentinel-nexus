
"""Human-approved simulated incident response."""

from datetime import datetime, timezone


ALLOWED_DECISIONS = {
    "APPROVED",
    "REJECTED"
}


def create_response_plan(severity):

    if severity == "CRITICAL":

        actions = [
            "Escalate incident to security analyst",
            "Review account authentication history",
            "Verify privilege modifications",
            "Preserve relevant security logs"
        ]

    elif severity == "HIGH":

        actions = [
            "Review suspicious account activity",
            "Inspect affected assets",
            "Verify related security events"
        ]

    elif severity == "MEDIUM":

        actions = [
            "Increase monitoring",
            "Review related events"
        ]

    else:

        actions = [
            "Continue normal monitoring"
        ]

    return {
        "severity": severity,
        "actions": actions,
        "execution_mode": "SIMULATION_ONLY",
        "requires_human_approval": True
    }


def record_decision(incident_id, decision, analyst="demo_analyst"):

    decision = decision.upper()

    if decision not in ALLOWED_DECISIONS:
        raise ValueError("Decision must be APPROVED or REJECTED.")

    if not incident_id or not str(incident_id).strip():
        raise ValueError("Incident ID is required.")

    if not analyst or not str(analyst).strip():
        raise ValueError("Analyst identity is required.")

    return {
        "incident_id": str(incident_id),
        "decision": decision,
        "analyst": str(analyst),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "execution_mode": "SIMULATION_ONLY"
    }


def execute_simulated_response(approval_record):

    if approval_record["decision"] != "APPROVED":
        return {
            "status": "NOT_EXECUTED",
            "message": "Response was not approved."
        }

    return {
        "status": "SIMULATED",
        "message": (
            "Approval recorded. No real system changes were made."
        ),
        "incident_id": approval_record["incident_id"]
    }
