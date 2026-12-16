
"""Central configuration for CyberSentinel Nexus."""

REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "asset"
]

MAX_UPLOAD_ROWS = 10000

CORRELATION_WINDOW_MINUTES = 60

ANOMALY_CONTAMINATION = "auto"

RISK_THRESHOLDS = {
    "LOW": 0,
    "MEDIUM": 20,
    "HIGH": 40,
    "CRITICAL": 70
}

EVENT_WEIGHTS = {
    "failed_login": 20,
    "successful_login": 20,
    "privilege_change": 15,
    "mfa_disabled": 15,
    "data_export": 15,
    "malware_detected": 25
}
