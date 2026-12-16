
from datetime import datetime, timezone


def format_timestamp(value):
    """Format a timestamp for dashboard display."""

    if not value:
        return "Unknown"

    try:
        timestamp = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        return timestamp.strftime("%d %b %Y, %H:%M:%S UTC")

    except (ValueError, TypeError):
        return str(value)


def get_severity(score):
    """Convert a risk score into a severity level."""

    score = max(0, min(100, int(score)))

    if score >= 80:
        return "CRITICAL"

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


def get_severity_color(severity):
    """Return a display color for severity."""

    colors = {
        "CRITICAL": "#DC2626",
        "HIGH": "#EA580C",
        "MEDIUM": "#D97706",
        "LOW": "#16A34A"
    }

    return colors.get(str(severity).upper(), "#64748B")


def calculate_percentage(part, total):
    """Calculate a safe percentage."""

    if total <= 0:
        return 0.0

    return round((part / total) * 100, 2)


def get_utc_timestamp():
    """Return the current UTC timestamp."""

    return datetime.now(timezone.utc).isoformat()


def safe_text(value, default="Unknown"):
    """Convert missing or empty values into safe display text."""

    if value is None:
        return default

    result = str(value).strip()

    return result if result else default
