
"""Rule-based cybersecurity detection engine."""


def detect_threats(data):

    alerts = []

    for ip, group in data.groupby("source_ip"):

        events = group["event_type"].tolist()

        failed = events.count("failed_login")

        if failed >= 3:

            alerts.append({
                "source_ip": ip,
                "rule": "Repeated Failed Login",
                "severity": "HIGH",
                "reason": f"{failed} failed login attempts"
            })

        if failed >= 3 and "successful_login" in events:

            alerts.append({
                "source_ip": ip,
                "rule": "Possible Account Compromise",
                "severity": "CRITICAL",
                "reason": "Successful login observed after failed attempts"
            })

        if "privilege_change" in events:

            alerts.append({
                "source_ip": ip,
                "rule": "Privilege Change",
                "severity": "HIGH",
                "reason": "Privilege change event observed"
            })

        if "mfa_disabled" in events:

            alerts.append({
                "source_ip": ip,
                "rule": "MFA Disabled",
                "severity": "HIGH",
                "reason": "Multi-factor authentication disabled"
            })

        if "data_export" in events:

            alerts.append({
                "source_ip": ip,
                "rule": "Data Export",
                "severity": "HIGH",
                "reason": "Data export event observed"
            })

        if "malware_detected" in events:

            alerts.append({
                "source_ip": ip,
                "rule": "Malware Indicator",
                "severity": "CRITICAL",
                "reason": "Malware detection event observed"
            })

    return alerts
