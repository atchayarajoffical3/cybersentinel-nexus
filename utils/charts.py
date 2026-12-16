
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go


def create_event_type_chart(data):
    """Create a chart showing event types."""

    if data.empty or "event_type" not in data.columns:
        return go.Figure()

    counts = (
        data["event_type"]
        .fillna("unknown")
        .value_counts()
        .reset_index()
    )

    counts.columns = ["event_type", "count"]

    fig = px.bar(
        counts,
        x="event_type",
        y="count",
        title="Security Events by Type",
        labels={
            "event_type": "Event Type",
            "count": "Number of Events"
        }
    )

    fig.update_layout(template="plotly_dark")

    return fig


def create_severity_chart(alerts):
    """Create a chart showing alert severity distribution."""

    if not alerts:
        return go.Figure()

    data = pd.DataFrame(alerts)

    if "severity" not in data.columns:
        return go.Figure()

    counts = (
        data["severity"]
        .fillna("UNKNOWN")
        .value_counts()
        .reset_index()
    )

    counts.columns = ["severity", "count"]

    fig = px.pie(
        counts,
        names="severity",
        values="count",
        title="Alert Severity Distribution",
        hole=0.4
    )

    fig.update_layout(template="plotly_dark")

    return fig


def create_risk_gauge(score):
    """Create a risk score gauge."""

    score = max(0, min(100, int(score)))

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            title={"text": "Incident Risk Score"},
            gauge={
                "axis": {"range": [0, 100]},
                "steps": [
                    {"range": [0, 30], "color": "#166534"},
                    {"range": [30, 60], "color": "#A16207"},
                    {"range": [60, 80], "color": "#C2410C"},
                    {"range": [80, 100], "color": "#991B1B"}
                ]
            }
        )
    )

    fig.update_layout(
        template="plotly_dark",
        height=300
    )

    return fig


def create_event_timeline(data):
    """Create a timeline of security events."""

    required = {"timestamp", "event_type"}

    if data.empty or not required.issubset(data.columns):
        return go.Figure()

    timeline = data.copy()

    timeline["timestamp"] = pd.to_datetime(
        timeline["timestamp"],
        errors="coerce",
        utc=True
    )

    timeline = timeline.dropna(subset=["timestamp"])

    if timeline.empty:
        return go.Figure()

    fig = px.scatter(
        timeline,
        x="timestamp",
        y="event_type",
        color="event_type",
        hover_data=[
            column for column in ["source_ip", "username", "asset"]
            if column in timeline.columns
        ],
        title="Security Event Timeline"
    )

    fig.update_layout(template="plotly_dark")

    return fig
