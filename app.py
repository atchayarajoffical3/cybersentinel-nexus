
import streamlit as st
import pandas as pd
import numpy as np
import networkx as nx
import plotly.graph_objects as go

from sklearn.ensemble import IsolationForest
from datetime import datetime, timedelta
from io import StringIO


# ============================================================
# CYBERSENTINEL NEXUS
# Explainable AI Cybersecurity Investigation Platform
# ============================================================

st.set_page_config(
    page_title="CyberSentinel Nexus",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "username",
    "event_type",
    "asset"
]

SUSPICIOUS_EVENTS = [
    "failed_login",
    "successful_login",
    "privilege_change",
    "mfa_disabled",
    "data_export",
    "malware_detected",
    "resource_access"
]


# ============================================================
# CUSTOM STYLING
# ============================================================

st.markdown("""
<style>
.main {
    background-color: #0b1120;
}

[data-testid="stMetric"] {
    background-color: #151f32;
    border: 1px solid #26354d;
    padding: 16px;
    border-radius: 12px;
}

div.stButton > button {
    border-radius: 8px;
    font-weight: bold;
}

h1, h2, h3 {
    color: #e5edff;
}

.small-note {
    color: #9caec7;
    font-size: 13px;
}
</style>
""", unsafe_allow_html=True)


# ============================================================
# SAMPLE DATA GENERATOR
# ============================================================

def generate_sample_data():

    base = datetime.now() - timedelta(hours=4)

    rows = [
        ["192.168.1.10", "alice", "failed_login", "Employee Portal", 8],
        ["192.168.1.10", "alice", "failed_login", "Employee Portal", 7],
        ["192.168.1.10", "alice", "failed_login", "Employee Portal", 6],
        ["192.168.1.10", "alice", "successful_login", "Employee Portal", 5],
        ["192.168.1.10", "alice", "resource_access", "Finance Server", 4],
        ["192.168.1.10", "alice", "privilege_change", "Finance Server", 3],
        ["192.168.1.10", "alice", "mfa_disabled", "Finance Server", 2],
        ["192.168.1.10", "alice", "data_export", "Finance Server", 1],
        ["10.0.0.25", "bob", "successful_login", "HR Portal", 50],
        ["10.0.0.25", "bob", "resource_access", "HR Portal", 45],
        ["10.0.0.30", "charlie", "successful_login", "Public Portal", 35],
        ["10.0.0.30", "charlie", "resource_access", "Public Portal", 30],
        ["10.0.0.40", "david", "malware_detected", "Workstation-04", 10],
    ]

    records = []

    for ip, user, event, asset, minutes_ago in rows:

        records.append({
            "timestamp": (
                base + timedelta(minutes=minutes_ago)
            ).isoformat(),
            "source_ip": ip,
            "username": user,
            "event_type": event,
            "asset": asset
        })

    return pd.DataFrame(records)


# ============================================================
# DATA VALIDATION
# ============================================================

def validate_data(df):

    missing = [
        col for col in REQUIRED_COLUMNS
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            "Missing required columns: " + ", ".join(missing)
        )

    if len(df) == 0:
        raise ValueError("The uploaded dataset is empty.")

    if len(df) > 10000:
        raise ValueError("Maximum supported upload is 10,000 rows.")

    df = df[REQUIRED_COLUMNS].copy()

    for col in ["source_ip", "username", "event_type", "asset"]:
        df[col] = df[col].fillna("unknown").astype(str).str.strip()

    df["event_type"] = df["event_type"].str.lower()

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        errors="coerce",
        utc=True
    )

    if df["timestamp"].isna().any():
        raise ValueError("Invalid or missing timestamps detected.")

    return df.sort_values("timestamp").reset_index(drop=True)


# ============================================================
# FEATURE ENGINEERING
# ============================================================

def create_features(df):

    features = df.groupby("source_ip").agg(
        total_events=("event_type", "count"),
        failed_logins=(
            "event_type",
            lambda x: (x == "failed_login").sum()
        ),
        privilege_changes=(
            "event_type",
            lambda x: (x == "privilege_change").sum()
        ),
        data_exports=(
            "event_type",
            lambda x: (x == "data_export").sum()
        ),
        unique_users=("username", "nunique"),
        unique_assets=("asset", "nunique")
    )

    return features.fillna(0)


# ============================================================
# AI ANOMALY DETECTION
# ============================================================

def detect_anomalies(df):

    features = create_features(df)

    result = df.copy()
    result["anomaly"] = 0

    if len(features) < 5:
        return result, features, False

    model = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=42
    )

    predictions = model.fit_predict(features)

    features["anomaly"] = (
        predictions == -1
    ).astype(int)

    anomaly_ips = features[
        features["anomaly"] == 1
    ].index

    result.loc[
        result["source_ip"].isin(anomaly_ips),
        "anomaly"
    ] = 1

    return result, features, True


# ============================================================
# RULE-BASED THREAT DETECTION
# ============================================================

def detect_rules(df):

    alerts = []

    for ip, group in df.groupby("source_ip"):

        failed = (
            group["event_type"] == "failed_login"
        ).sum()

        if failed >= 3:
            alerts.append({
                "source_ip": ip,
                "rule": "Repeated Failed Login",
                "severity": "HIGH",
                "reason": f"{failed} failed login events"
            })

        if (
            "successful_login" in group["event_type"].values
            and failed >= 3
        ):
            alerts.append({
                "source_ip": ip,
                "rule": "Possible Account Compromise",
                "severity": "CRITICAL",
                "reason": "Successful login observed after repeated failures"
            })

        if "privilege_change" in group["event_type"].values:
            alerts.append({
                "source_ip": ip,
                "rule": "Privilege Escalation Indicator",
                "severity": "HIGH",
                "reason": "Privilege change event observed"
            })

        if "mfa_disabled" in group["event_type"].values:
            alerts.append({
                "source_ip": ip,
                "rule": "MFA Disabled",
                "severity": "HIGH",
                "reason": "Multi-factor authentication disabled"
            })

        if "data_export" in group["event_type"].values:
            alerts.append({
                "source_ip": ip,
                "rule": "Data Export Activity",
                "severity": "HIGH",
                "reason": "Data export event observed"
            })

        if "malware_detected" in group["event_type"].values:
            alerts.append({
                "source_ip": ip,
                "rule": "Malware Indicator",
                "severity": "CRITICAL",
                "reason": "Malware detection event observed"
            })

    return pd.DataFrame(
        alerts,
        columns=["source_ip", "rule", "severity", "reason"]
    )


# ============================================================
# RISK SCORING ENGINE
# ============================================================

def calculate_risk(df):

    score = 0
    reasons = []

    event_counts = df["event_type"].value_counts()

    failed = event_counts.get("failed_login", 0)

    if failed >= 3:
        score += 20
        reasons.append("Repeated failed login attempts (+20)")

    if (
        failed >= 3
        and event_counts.get("successful_login", 0) > 0
    ):
        score += 20
        reasons.append("Successful login after failures (+20)")

    if event_counts.get("privilege_change", 0) > 0:
        score += 15
        reasons.append("Privilege change detected (+15)")

    if event_counts.get("mfa_disabled", 0) > 0:
        score += 15
        reasons.append("MFA disabled (+15)")

    if event_counts.get("data_export", 0) > 0:
        score += 15
        reasons.append("Data export detected (+15)")

    if event_counts.get("malware_detected", 0) > 0:
        score += 25
        reasons.append("Malware indicator detected (+25)")

    if "anomaly" in df.columns and df["anomaly"].sum() > 0:
        score += 10
        reasons.append("AI anomaly indicator (+10)")

    score = min(score, 100)

    if score >= 70:
        severity = "CRITICAL"
    elif score >= 40:
        severity = "HIGH"
    elif score >= 20:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return score, severity, reasons


# ============================================================
# ATTACK RELATIONSHIP GRAPH
# ============================================================

def create_attack_graph(df):

    graph = nx.Graph()

    for index, row in df.iterrows():

        event_id = f"Event {index + 1}"

        graph.add_node(
            event_id,
            event=row["event_type"],
            user=row["username"],
            ip=row["source_ip"],
            asset=row["asset"]
        )

    for i in range(len(df)):

        for j in range(i + 1, len(df)):

            first = df.iloc[i]
            second = df.iloc[j]

            same_user = first["username"] == second["username"]
            same_ip = first["source_ip"] == second["source_ip"]

            time_difference = abs(
                (second["timestamp"] - first["timestamp"])
                .total_seconds()
            )

            if (
                (same_user or same_ip)
                and time_difference <= 3600
            ):

                graph.add_edge(
                    f"Event {i + 1}",
                    f"Event {j + 1}"
                )

    return graph


def draw_attack_graph(graph):

    if graph.number_of_nodes() == 0:
        st.info("No graph data available.")
        return

    positions = nx.spring_layout(
        graph,
        seed=42
    )

    edge_x = []
    edge_y = []

    for source, target in graph.edges():

        x0, y0 = positions[source]
        x1, y1 = positions[target]

        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        mode="lines",
        line=dict(width=1, color="#607d9b"),
        hoverinfo="none"
    )

    node_x = []
    node_y = []
    node_text = []

    for node in graph.nodes():

        x, y = positions[node]

        node_x.append(x)
        node_y.append(y)

        details = graph.nodes[node]

        node_text.append(
            f"{node}<br>"
            f"Event: {details['event']}<br>"
            f"User: {details['user']}<br>"
            f"IP: {details['ip']}<br>"
            f"Asset: {details['asset']}"
        )

    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers+text",
        text=list(graph.nodes()),
        textposition="top center",
        hovertext=node_text,
        hoverinfo="text",
        marker=dict(
            size=18,
            color="#38bdf8",
            line=dict(width=2, color="#ffffff")
        )
    )

    fig = go.Figure(
        data=[edge_trace, node_trace]
    )

    fig.update_layout(
        title="Security Event Relationship Graph",
        showlegend=False,
        height=550,
        template="plotly_dark",
        xaxis=dict(visible=False),
        yaxis=dict(visible=False)
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )


# ============================================================
# COUNTERFACTUAL ANALYSIS
# ============================================================

def perform_counterfactual(df):

    original_score, _, _ = calculate_risk(df)

    results = []

    for index in df.index:

        modified = df.drop(index).copy()

        modified_score, _, _ = calculate_risk(modified)

        results.append({
            "event_removed": index + 1,
            "original_score": original_score,
            "new_score": modified_score,
            "score_difference": original_score - modified_score
        })

    return pd.DataFrame(results)


# ============================================================
# REPORT EXPORT
# ============================================================

def export_report(df, alerts):

    output = StringIO()

    df.to_csv(output, index=False)

    return output.getvalue()


# ============================================================
# SESSION STATE
# ============================================================

if "events" not in st.session_state:
    st.session_state.events = generate_sample_data()

if "decisions" not in st.session_state:
    st.session_state.decisions = []


# ============================================================
# SIDEBAR NAVIGATION
# ============================================================

st.sidebar.title("🛡️ CyberSentinel Nexus")

st.sidebar.caption(
    "AI-Powered Cybersecurity Investigation Platform"
)

page = st.sidebar.radio(
    "Navigation",
    [
        "Overview",
        "Event Ingestion",
        "Threat Detection",
        "Attack Chain",
        "Incident Investigation",
        "Counterfactual Analysis",
        "Response Center",
        "System Health"
    ]
)

st.sidebar.divider()

st.sidebar.caption(
    "Prototype mode | Synthetic demo data"
)


# ============================================================
# LOAD CURRENT DATA
# ============================================================

events = st.session_state.events.copy()

try:
    events = validate_data(events)
    analyzed_events, features, model_trained = detect_anomalies(events)
    alerts = detect_rules(analyzed_events)
    risk_score, severity, reasons = calculate_risk(analyzed_events)
    graph = create_attack_graph(analyzed_events)

except Exception as error:

    st.error(f"Data processing error: {error}")
    st.stop()


# ============================================================
# PAGE 1: OVERVIEW
# ============================================================

if page == "Overview":

    st.title("🛡️ CyberSentinel Nexus")

    st.subheader(
        "Intelligent Threat Detection and Investigation"
    )

    st.caption(
        "Explainable AI-assisted security event analysis."
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Events", len(events))
    c2.metric("Threat Alerts", len(alerts))
    c3.metric("Risk Score", f"{risk_score}/100")
    c4.metric("Severity", severity)

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Event Distribution")

        distribution = events["event_type"].value_counts()

        st.bar_chart(distribution)

    with right:

        st.subheader("Threat Severity")

        if not alerts.empty:
            st.bar_chart(alerts["severity"].value_counts())
        else:
            st.success("No rule-based alerts detected.")

    st.subheader("Recent Security Events")

    st.dataframe(
        analyzed_events.sort_values(
            "timestamp",
            ascending=False
        ),
        use_container_width=True,
        hide_index=True
    )

    st.info(
        "Risk scores are heuristic indicators, not proof of an attack."
    )


# ============================================================
# PAGE 2: EVENT INGESTION
# ============================================================

elif page == "Event Ingestion":

    st.title("📥 Security Event Ingestion")

    st.write(
        "Upload security logs in CSV format."
    )

    uploaded_file = st.file_uploader(
        "Upload CSV",
        type=["csv"]
    )

    if uploaded_file:

        try:

            uploaded = pd.read_csv(uploaded_file)

            validated = validate_data(uploaded)

            st.success(
                f"Successfully validated {len(validated)} events."
            )

            st.dataframe(
                validated,
                use_container_width=True
            )

            if st.button("Use Uploaded Dataset"):

                st.session_state.events = validated
                st.success("Dataset loaded successfully.")
                st.rerun()

        except Exception as error:

            st.error(str(error))

    st.divider()

    st.subheader("Required CSV Columns")

    st.code(
        "timestamp,source_ip,username,event_type,asset"
    )

    if st.button("Restore Synthetic Demo Dataset"):

        st.session_state.events = generate_sample_data()
        st.success("Demo dataset restored.")
        st.rerun()


# ============================================================
# PAGE 3: THREAT DETECTION
# ============================================================

elif page == "Threat Detection":

    st.title("🔍 AI Threat Detection")

    st.subheader("Anomaly Detection")

    if model_trained:

        st.success(
            "Isolation Forest trained on the current event dataset."
        )

        anomaly_count = int(
            analyzed_events["anomaly"].sum()
        )

        st.metric(
            "Events associated with anomalous IP groups",
            anomaly_count
        )

    else:

        st.warning(
            "At least five distinct source IP groups are required "
            "to train the anomaly detector."
        )

    st.subheader("Rule-Based Threat Detection")

    if alerts.empty:

        st.success("No rule alerts detected.")

    else:

        st.dataframe(
            alerts,
            use_container_width=True,
            hide_index=True
        )

    st.subheader("Source IP Feature Analysis")

    st.dataframe(
        features,
        use_container_width=True
    )


# ============================================================
# PAGE 4: ATTACK CHAIN
# ============================================================

elif page == "Attack Chain":

    st.title("🕸️ Attack Relationship Reconstruction")

    st.write(
        "Events are connected when they share a username "
        "or source IP and occur within a 60-minute window."
    )

    draw_attack_graph(graph)

    st.metric(
        "Relationship Connections",
        graph.number_of_edges()
    )

    st.warning(
        "Connections indicate shared attributes and timing. "
        "They do not independently prove an attack chain."
    )


# ============================================================
# PAGE 5: INCIDENT INVESTIGATION
# ============================================================

elif page == "Incident Investigation":

    st.title("🔬 Incident Investigation")

    st.metric(
        "Current Risk Score",
        f"{risk_score}/100"
    )

    st.metric(
        "Severity",
        severity
    )

    st.subheader("Evidence and Explanations")

    if reasons:

        for reason in reasons:
            st.write("•", reason)

    else:

        st.success("No risk indicators triggered.")

    st.subheader("Detected Alerts")

    if not alerts.empty:

        st.dataframe(
            alerts,
            use_container_width=True
        )

    else:

        st.info("No alerts available.")

    st.subheader("Event Timeline")

    st.dataframe(
        analyzed_events[
            [
                "timestamp",
                "source_ip",
                "username",
                "event_type",
                "asset"
            ]
        ],
        use_container_width=True,
        hide_index=True
    )


# ============================================================
# PAGE 6: COUNTERFACTUAL ANALYSIS
# ============================================================

elif page == "Counterfactual Analysis":

    st.title("🧪 Counterfactual Risk Analysis")

    st.write(
        "Evaluate how the heuristic risk score changes "
        "when individual events are excluded."
    )

    counterfactual_results = perform_counterfactual(
        analyzed_events
    )

    st.metric(
        "Original Risk Score",
        f"{risk_score}/100"
    )

    st.dataframe(
        counterfactual_results,
        use_container_width=True,
        hide_index=True
    )

    st.bar_chart(
        counterfactual_results.set_index(
            "event_removed"
        )["score_difference"]
    )

    st.caption(
        "This is score sensitivity analysis, not causal proof "
        "that an excluded event is false or irrelevant."
    )


# ============================================================
# PAGE 7: RESPONSE CENTER
# ============================================================

elif page == "Response Center":

    st.title("🚨 Security Response Center")

    st.warning(
        "All response actions are simulated. "
        "No actual user accounts, devices, or networks are modified."
    )

    st.metric(
        "Incident Severity",
        severity
    )

    st.subheader("Suggested Response")

    recommendations = []

    if severity in ["HIGH", "CRITICAL"]:

        recommendations = [
            "Request analyst verification",
            "Review affected account activity",
            "Check MFA and privilege-change history",
            "Preserve relevant security logs"
        ]

    else:

        recommendations = [
            "Continue monitoring",
            "Review suspicious event patterns"
        ]

    for item in recommendations:
        st.write("•", item)

    st.divider()

    st.subheader("Human Approval Workflow")

    if st.button("Approve Simulated Response"):

        st.session_state.decisions.append({
            "time": datetime.now().isoformat(),
            "decision": "APPROVED",
            "risk": risk_score
        })

        st.success(
            "Simulated response approved by analyst."
        )

    if st.button("Reject Simulated Response"):

        st.session_state.decisions.append({
            "time": datetime.now().isoformat(),
            "decision": "REJECTED",
            "risk": risk_score
        })

        st.info(
            "Simulated response rejected by analyst."
        )

    st.subheader("Decision History")

    if st.session_state.decisions:

        st.dataframe(
            pd.DataFrame(st.session_state.decisions),
            use_container_width=True
        )

    else:

        st.info("No decisions recorded in this session.")


# ============================================================
# PAGE 8: SYSTEM HEALTH
# ============================================================

elif page == "System Health":

    st.title("⚙️ System Health")

    health = {
        "Data ingestion": "Operational",
        "Data validation": "Operational",
        "Rule engine": "Operational",
        "Risk scoring": "Operational",
        "Attack relationship graph": "Operational",
        "Counterfactual analysis": "Operational",
        "Response simulation": "Operational"
    }

    if model_trained:
        health["Isolation Forest"] = "Trained"
    else:
        health["Isolation Forest"] = "Insufficient IP groups"

    for component, status in health.items():

        st.write(
            f"**{component}:** {status}"
        )

    st.subheader("Environment")

    st.write("Python-based Streamlit application")
    st.write("Dataset size:", len(events))
    st.write("Distinct source IPs:", events["source_ip"].nunique())

    st.subheader("Export Security Events")

    csv_data = export_report(events, alerts)

    st.download_button(
        "Download Event Report",
        data=csv_data,
        file_name="cybersentinel_report.csv",
        mime="text/csv"
    )


# ============================================================
# FOOTER
# ============================================================

st.divider()

st.caption(
    "CyberSentinel Nexus | AI-assisted cybersecurity prototype | "
    "Human verification required | Simulated response only"
)
