
from pathlib import Path

import streamlit as st
import pandas as pd
import plotly.graph_objects as go

from core.data_loader import load_csv, load_dataframe
from core.anomaly_detector import detect_anomalies
from core.rule_engine import detect_threats
from core.risk_engine import calculate_risk
from core.counterfactual_engine import analyze_counterfactuals
from core.attack_graph import build_attack_graph, get_graph_summary
from core.explanation_engine import explain_incident, get_recommended_actions
from core.response_engine import create_response_plan, record_decision, execute_simulated_response

from database import (
    initialize_database,
    save_incident,
    save_decision,
    get_incident_history,
    get_decision_history,
)

from utils.charts import (
    create_event_type_chart,
    create_severity_chart,
    create_risk_gauge,
    create_event_timeline,
)
from utils.export_reports import (
    export_events_csv,
    export_incident_json,
    export_alerts_csv,
)


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

st.set_page_config(
    page_title="CyberSentinel Nexus",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
.stApp {
    background-color: #0b1120;
}
[data-testid="stMetric"] {
    background-color: #151f32;
    border: 1px solid #26354d;
    padding: 14px;
    border-radius: 10px;
}
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

try:
    initialize_database()
    database_ready = True
except Exception as error:
    database_ready = False
    st.error(f"Database initialization failed: {error}")


# --------------------------------------------------
# SIDEBAR AND DATA INPUT
# --------------------------------------------------

st.sidebar.title("🛡️ CyberSentinel Nexus")
st.sidebar.caption("Explainable AI Cybersecurity Investigation")

page = st.sidebar.radio(
    "Navigation",
    [
        "Security Dashboard",
        "Incident Investigation",
        "Attack Relationship Graph",
        "Counterfactual Analysis",
        "Incident History",
    ],
)

st.sidebar.divider()
st.sidebar.subheader("Event Data")

data_source = st.sidebar.radio(
    "Choose data source",
    ["Sample Events", "Benign Events", "Attack Scenario", "Upload CSV"],
)

uploaded_file = None

if data_source == "Upload CSV":
    uploaded_file = st.sidebar.file_uploader(
        "Upload security event CSV",
        type=["csv"],
    )


# --------------------------------------------------
# LOAD DATA
# --------------------------------------------------

data = None

try:
    if data_source == "Upload CSV":
        if uploaded_file is not None:
            data = load_csv(uploaded_file)

    else:
        filenames = {
            "Sample Events": "sample_events.csv",
            "Benign Events": "benign_events.csv",
            "Attack Scenario": "attack_scenario.csv",
        }

        csv_path = BASE_DIR / "data" / filenames[data_source]

        if not csv_path.exists():
            st.error(f"Dataset not found: {csv_path}")
        else:
            data = load_csv(csv_path)

except Exception as error:
    st.error(f"Unable to load event data: {error}")


# --------------------------------------------------
# RUN ANALYSIS
# --------------------------------------------------

if data is not None:

    anomaly_result = detect_anomalies(data)

    analyzed_data = data.copy()

    anomalous_ips = anomaly_result.get("anomalous_ips", [])

    analyzed_data["anomaly"] = (
        analyzed_data["source_ip"].isin(anomalous_ips).astype(int)
    )

    alerts = detect_threats(analyzed_data)
    risk = calculate_risk(analyzed_data)
    explanation = explain_incident(analyzed_data)
    recommended_actions = get_recommended_actions(explanation)
    response_plan = create_response_plan(risk["severity"])

    graph = build_attack_graph(analyzed_data)
    graph_summary = get_graph_summary(graph)

    counterfactual = analyze_counterfactuals(analyzed_data)

    st.title("🛡️ CyberSentinel Nexus")
    st.caption("AI-Assisted Security Event Analysis and Investigation")

    st.info(
        f"Loaded {len(analyzed_data)} events from: {data_source}"
    )

    # --------------------------------------------------
    # SECURITY DASHBOARD
    # --------------------------------------------------

    if page == "Security Dashboard":

        st.header("Security Overview")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Events", len(analyzed_data))
        col2.metric("Threat Alerts", len(alerts))
        col3.metric("Risk Score", f'{risk["score"]}/100')
        col4.metric("Anomalous IPs", len(anomalous_ips))

        left, right = st.columns(2)

        with left:
            st.plotly_chart(
                create_risk_gauge(risk["score"]),
                use_container_width=True,
            )

        with right:
            st.plotly_chart(
                create_event_type_chart(analyzed_data),
                use_container_width=True,
            )

        st.plotly_chart(
            create_severity_chart(alerts),
            use_container_width=True,
        )

        st.plotly_chart(
            create_event_timeline(analyzed_data),
            use_container_width=True,
        )

        st.subheader("Risk Explanation")

        for reason in risk["reasons"]:
            st.write(f"• {reason}")

        if not risk["reasons"]:
            st.success("No risk indicators were identified by the current rules.")

        st.subheader("Detected Threats")

        if alerts:
            st.dataframe(
                pd.DataFrame(alerts),
                use_container_width=True,
            )
        else:
            st.success("No rule-based threat alerts detected.")

        st.subheader("Anomaly Detection")

        if anomaly_result["status"] == "success":
            st.write("IsolationForest analysis completed.")
            st.write("Anomalous IP addresses:", anomalous_ips)
            st.dataframe(
                anomaly_result["features"],
                use_container_width=True,
            )
        else:
            st.warning(anomaly_result["message"])

        st.download_button(
            "Download Event CSV",
            data=export_events_csv(analyzed_data),
            file_name="cybersentinel_events.csv",
            mime="text/csv",
        )

        st.download_button(
            "Download Alerts CSV",
            data=export_alerts_csv(alerts),
            file_name="cybersentinel_alerts.csv",
            mime="text/csv",
        )

    # --------------------------------------------------
    # INCIDENT INVESTIGATION
    # --------------------------------------------------

    elif page == "Incident Investigation":

        st.header("Incident Investigation")

        st.subheader("Evidence Summary")

        st.write(f'**Risk Score:** {risk["score"]}/100')
        st.write(f'**Severity:** {risk["severity"]}')
        st.write(f'**Evidence Events:** {explanation["evidence_count"]}')

        st.subheader("Risk Factors")

        for reason in explanation["risk_reasons"]:
            st.write(f"• {reason}")

        st.subheader("Recommended Analyst Actions")

        for action in recommended_actions:
            st.write(f"• {action}")

        st.subheader("Event Evidence")

        evidence = pd.DataFrame(explanation["evidence"])
        st.dataframe(evidence, use_container_width=True)

        st.warning(explanation["analyst_note"])

        st.divider()
        st.subheader("Save Investigation")

        if not database_ready:
            st.error("Database is unavailable. Investigation cannot be saved.")
        elif st.button("Save Incident to Database", type="primary"):
            try:
                incident_id = save_incident(
                    risk_score=risk["score"],
                    severity=risk["severity"],
                    event_count=len(analyzed_data),
                    summary={
                        "risk_reasons": risk["reasons"],
                        "alert_count": len(alerts),
                        "anomalous_ips": anomalous_ips,
                        "data_source": data_source,
                    },
                    events=analyzed_data.to_dict("records"),
                )

                st.session_state["current_incident_id"] = incident_id
                st.success(f"Incident saved successfully: {incident_id}")

            except Exception as error:
                st.error(f"Unable to save incident: {error}")

        if st.session_state.get("current_incident_id"):
            st.caption(
                "Current saved incident: "
                + st.session_state["current_incident_id"]
            )

        st.download_button(
            "Download Investigation JSON",
            data=export_incident_json(
                {
                    "risk": risk,
                    "explanation": explanation,
                    "graph_summary": graph_summary,
                },
                events=analyzed_data.to_dict("records"),
            ),
            file_name="cybersentinel_investigation.json",
            mime="application/json",
        )

    # --------------------------------------------------
    # ATTACK RELATIONSHIP GRAPH
    # --------------------------------------------------

    elif page == "Attack Relationship Graph":

        st.header("Attack Relationship Graph")

        col1, col2, col3 = st.columns(3)

        col1.metric("Event Nodes", graph_summary["total_events"])
        col2.metric("Relationships", graph_summary["relationships"])
        col3.metric("Investigation Groups", graph_summary["investigation_groups"])

        if graph.number_of_nodes() > 0:

            positions = __import__("networkx").spring_layout(
                graph,
                seed=42,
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
                line=dict(width=1, color="#64748b"),
                hoverinfo="none",
            )

            node_x = []
            node_y = []
            node_text = []

            for node in graph.nodes():
                x, y = positions[node]
                details = graph.nodes[node]

                node_x.append(x)
                node_y.append(y)

                node_text.append(
                    f'{details["event_id"]}<br>'
                    f'Type: {details["event_type"]}<br>'
                    f'IP: {details["source_ip"]}<br>'
                    f'User: {details["username"]}<br>'
                    f'Asset: {details["asset"]}'
                )

            node_trace = go.Scatter(
                x=node_x,
                y=node_y,
                mode="markers",
                marker=dict(size=13, color="#38bdf8"),
                text=node_text,
                hoverinfo="text",
            )

            figure = go.Figure(
                data=[edge_trace, node_trace],
                layout=go.Layout(
                    template="plotly_dark",
                    showlegend=False,
                    hovermode="closest",
                    margin=dict(l=10, r=10, t=30, b=10),
                    xaxis=dict(visible=False),
                    yaxis=dict(visible=False),
                ),
            )

            st.plotly_chart(figure, use_container_width=True)

            st.caption(
                "Edges represent shared IP, username, or asset within the "
                "configured time window. They do not prove causation."
            )

        else:
            st.info("No event relationships available.")

    # --------------------------------------------------
    # COUNTERFACTUAL ANALYSIS
    # --------------------------------------------------

    elif page == "Counterfactual Analysis":

        st.header("Counterfactual Risk Sensitivity")

        st.write(
            "This analysis removes one event at a time and recalculates "
            "the heuristic risk score."
        )

        st.metric(
            "Original Risk Score",
            f'{counterfactual["original"]["score"]}/100',
        )

        comparisons = counterfactual["comparisons"]

        if not comparisons.empty:
            st.dataframe(comparisons, use_container_width=True)

            st.plotly_chart(
                go.Figure(
                    data=[
                        go.Bar(
                            x=comparisons["removed_event"].astype(str),
                            y=comparisons["score_difference"],
                        )
                    ],
                    layout=go.Layout(
                        title="Risk Score Change After Removing Each Event",
                        template="plotly_dark",
                        xaxis_title="Removed Event Index",
                        yaxis_title="Score Difference",
                    ),
                ),
                use_container_width=True,
            )
        else:
            st.info("No counterfactual comparisons available.")

        st.caption(
            "Score sensitivity is not proof of causal impact or attacker intent."
        )

    # --------------------------------------------------
    # INCIDENT HISTORY
    # --------------------------------------------------

    elif page == "Incident History":

        st.header("Stored Incident History")

        if database_ready:

            try:
                history = get_incident_history(limit=100)

                if history:
                    st.dataframe(
                        pd.DataFrame(history),
                        use_container_width=True,
                    )
                else:
                    st.info("No incidents have been saved yet.")

                st.subheader("Analyst Decision History")

                decisions = get_decision_history(limit=100)

                if decisions:
                    st.dataframe(
                        pd.DataFrame(decisions),
                        use_container_width=True,
                    )
                else:
                    st.info("No analyst decisions have been recorded.")

            except Exception as error:
                st.error(f"Unable to retrieve history: {error}")

        else:
            st.error("Database is unavailable.")

    # --------------------------------------------------
    # HUMAN-APPROVED SIMULATED RESPONSE
    # --------------------------------------------------

    st.sidebar.divider()
    st.sidebar.subheader("Analyst Response")

    st.sidebar.caption(
        "Save an incident from Incident Investigation before recording "
        "a response decision."
    )

    current_incident_id = st.session_state.get("current_incident_id")

    if current_incident_id and database_ready:

        st.sidebar.write("Response plan:")

        for action in response_plan["actions"]:
            st.sidebar.write(f"• {action}")

        st.sidebar.caption("Simulation only — no real system changes.")

        analyst = st.sidebar.text_input(
            "Analyst ID",
            value="demo_analyst",
        )

        if st.sidebar.button("Approve Simulated Response"):
            try:
                approval = record_decision(
                    current_incident_id,
                    "APPROVED",
                    analyst,
                )

                save_decision(
                    current_incident_id,
                    "APPROVED",
                    analyst,
                )

                result = execute_simulated_response(approval)

                st.sidebar.success(result["message"])

            except Exception as error:
                st.sidebar.error(f"Approval failed: {error}")

        if st.sidebar.button("Reject Response"):
            try:
                record_decision(
                    current_incident_id,
                    "REJECTED",
                    analyst,
                )

                save_decision(
                    current_incident_id,
                    "REJECTED",
                    analyst,
                )

                st.sidebar.info("Rejection recorded. No response executed.")

            except Exception as error:
                st.sidebar.error(f"Decision recording failed: {error}")

    # --------------------------------------------------
    # LIMITATIONS
    # --------------------------------------------------

    st.divider()

    st.caption(
        "Prototype notice: Risk scores are heuristic, anomaly detection "
        "is not proof of malicious activity, event relationships do not "
        "prove causation, and response actions are simulated only. "
        "Use synthetic or anonymized logs in this public demonstration."
    )

else:
    st.title("🛡️ CyberSentinel Nexus")
    st.info("Choose a sample dataset or upload a valid CSV to begin analysis.")
    st.markdown(
        "Required columns: `timestamp`, `source_ip`, `username`, "
        "`event_type`, `asset`"
    )
