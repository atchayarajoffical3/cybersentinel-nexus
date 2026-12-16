# 🛡️ CyberSentinel Nexus
### Explainable AI-Powered Cybersecurity Threat Analysis and Attack Relationship Investigation

<p align="center">
  <strong>Detect. Correlate. Explain. Respond.</strong>
</p>

<p align="center">
  <a href="https://atchayarajoffical3-cybersentinel-nexus-app-xjwdsq.streamlit.app/">🚀 Live Demo</a> •
  <a href="https://github.com/atchayarajoffical3/cybersentinel-nexus/actions">⚙️ Automated Tests</a>
</p>

---

## 📌 Overview

**CyberSentinel Nexus** is an AI-assisted cybersecurity event analysis platform designed to help security analysts identify suspicious activity, investigate related security events, understand risk factors, and evaluate simulated response decisions.

The platform combines rule-based threat detection, machine learning-based anomaly detection, heuristic risk scoring, event correlation, explainable incident investigation, and human-in-the-loop response management in one interactive dashboard.

Instead of presenting isolated security alerts, CyberSentinel Nexus helps analysts explore relationships between events and understand why an event or investigation may require attention.

## 🎯 Problem Statement

Security environments generate large volumes of logs and security events. Traditional alert-driven approaches can make it difficult for analysts to:

- Identify suspicious patterns across multiple events.
- Distinguish unusual activity from known rule violations.
- Understand why an alert has a particular risk level.
- Investigate relationships between users, IP addresses, and assets.
- Evaluate how individual events influence a risk score.
- Maintain a record of investigation and response decisions.

## 💡 Proposed Solution

CyberSentinel Nexus provides an integrated investigation workflow:

1. **Ingest** – Load security event records from CSV files.
2. **Validate** – Check required fields and normalize event data.
3. **Detect** – Apply rule-based detection and Isolation Forest anomaly detection.
4. **Score** – Calculate a heuristic risk score and severity.
5. **Correlate** – Identify relationships between events.
6. **Visualize** – Explore event relationships through an interactive graph.
7. **Explain** – Present evidence, risk factors, and recommended actions.
8. **Evaluate** – Perform counterfactual risk sensitivity analysis.
9. **Record** – Store incidents and analyst decisions in SQLite.
10. **Respond** – Demonstrate human-approved simulated response workflows.

## ✨ Key Features

### 1. Security Event Ingestion and Validation
- CSV upload support.
- Built-in synthetic datasets.
- Required-column validation.
- Timestamp normalization and event preprocessing.

### 2. Rule-Based Threat Detection
Identifies configured suspicious event patterns, including:
- Repeated failed login activity.
- Successful login following failed attempts.
- Privilege changes.
- Multi-factor authentication disablement.
- Data export activity.
- Malware-related events.

### 3. Machine Learning Anomaly Detection
Uses **Isolation Forest** from Scikit-learn to identify unusual IP-level activity patterns.

### 4. Explainable Risk Scoring
- Heuristic risk scoring.
- Severity classification.
- Risk factor summaries.
- Evidence-based incident investigation.

### 5. Event Correlation and Attack Relationship Graph
Uses shared IP addresses, usernames, and assets within a configured time window to identify relationships between security events.

NetworkX constructs the relationship graph, while Plotly provides interactive visualization.

### 6. Counterfactual Risk Sensitivity Analysis
Evaluates how removing individual events changes the calculated heuristic risk score.

This helps analysts understand which events contribute to the overall score.

### 7. Incident History and Decision Management
SQLite stores:
- Incident records.
- Associated event information.
- Analyst decisions.
- Simulated response status.

### 8. Human-in-the-Loop Response
Allows an analyst to approve or reject a proposed simulated response.

No real endpoint isolation, IP blocking, or infrastructure modification is performed.

### 9. Report Export
- CSV event exports.
- CSV alert exports.
- JSON investigation reports.

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[CSV Upload / Sample Datasets] --> B[Data Validation]
    B --> C[Feature Engineering]
    C --> D[Rule-Based Detection]
    C --> E[Isolation Forest]
    D --> F[Risk Scoring]
    E --> F
    F --> G[Explainable Investigation]
    G --> H[Event Correlation]
    H --> I[Attack Relationship Graph]
    G --> J[Counterfactual Analysis]
    G --> K[Analyst Review]
    K --> L[Simulated Response]
    G --> M[SQLite Database]
    K --> M
    I --> N[Streamlit Dashboard]
    J --> N
    M --> N
```

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application development |
| Streamlit | Interactive web dashboard |
| Pandas | Data processing |
| NumPy | Numerical operations |
| Scikit-learn | Isolation Forest anomaly detection |
| NetworkX | Event relationship graph |
| Plotly | Interactive visualizations |
| SQLite | Incident and decision storage |
| Pytest | Automated testing |
| GitHub Actions | Continuous integration |
| Streamlit Community Cloud | Application deployment |

## 📂 Repository Structure

```text
cybersentinel-nexus/
│
├── app.py
├── requirements.txt
├── .gitignore
│
├── core/
│   ├── config.py
│   ├── data_loader.py
│   ├── data_validator.py
│   ├── feature_engineering.py
│   ├── anomaly_detector.py
│   ├── rule_engine.py
│   ├── risk_engine.py
│   ├── counterfactual_engine.py
│   ├── correlation_engine.py
│   ├── attack_graph.py
│   ├── explanation_engine.py
│   └── response_engine.py
│
├── database/
│   ├── __init__.py
│   ├── schema.sql
│   └── db_manager.py
│
├── data/
│   ├── sample_events.csv
│   ├── benign_events.csv
│   └── attack_scenario.csv
│
├── utils/
│   ├── __init__.py
│   ├── helpers.py
│   ├── charts.py
│   └── export_reports.py
│
├── tests/
│   ├── test_data_validator.py
│   ├── test_rule_engine.py
│   ├── test_risk_engine.py
│   ├── test_counterfactual.py
│   └── test_database.py
│
└── .github/
    └── workflows/
        └── tests.yml
```

## 🚀 Live Application

Experience the deployed prototype:

**[Launch CyberSentinel Nexus](https://atchayarajoffical3-cybersentinel-nexus-app-xjwdsq.streamlit.app/)**

## ⚙️ Run Locally

### Prerequisites

- Python 3.11 or compatible version.
- Git.
- Internet connection for installing dependencies.

### 1. Clone the repository

```bash
git clone https://github.com/atchayarajoffical3/cybersentinel-nexus.git
cd cybersentinel-nexus
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it on Windows:

```bash
venv\Scripts\activate
```

On macOS/Linux:

```bash
source venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Run the application

```bash
streamlit run app.py
```

The application will open in your browser, typically at:

`http://localhost:8501`

## 🧪 Testing and Continuous Integration

The project uses Pytest for automated testing.

Run tests locally:

```bash
pytest -v
```

GitHub Actions automatically runs the test suite when changes are pushed to the `main` branch or when a pull request targets `main`.

**[View GitHub Actions](https://github.com/atchayarajoffical3/cybersentinel-nexus/actions)**

## 🔐 Security and Responsible Use

CyberSentinel Nexus is an educational and hackathon prototype.

- Use synthetic or anonymized security logs for public demonstrations.
- Do not upload confidential organizational logs to the public deployment.
- Validate and review input data before analysis.
- Treat anomaly detection results as investigation signals, not confirmed attacks.
- Review all recommendations before taking any real-world action.
- Response actions are simulated and do not modify external infrastructure.

## ⚠️ Current Limitations

- Risk scores are heuristic indicators, not calibrated attack probabilities.
- Isolation Forest results depend on the supplied dataset and feature representation.
- Event correlation identifies relationships, not confirmed attacker movement.
- Counterfactual analysis measures score sensitivity, not causal impact.
- SQLite persistence on hosted environments may be affected by application restarts or redeployments.
- The current prototype does not provide live SIEM integrations or automated real-world incident containment.

## 🔮 Future Enhancements

Potential future development includes:

- Real-time SIEM and log-source integrations.
- Advanced threat intelligence enrichment.
- More robust event sequence analysis.
- Improved false-positive evaluation.
- Persistent managed database deployment.
- Role-based analyst access.
- Secure audit logging.
- Controlled integration with security orchestration platforms.
- Evaluation against labeled cybersecurity datasets.

## 🎓 Project Context

**Hackathon:** ActTrident AI Hackathon 2026  
**Track:** AI-Powered Cybersecurity  
**Round:** Round 2 – Engineer & Secure

## 👨‍💻 Author

**Atchayaraj M**

B.Tech Information Technology

GitHub: [@atchayarajoffical3](https://github.com/atchayarajoffical3)

---

<p align="center">
  <strong>CyberSentinel Nexus</strong><br>
  Detect suspicious activity. Connect the evidence. Explain the risk. Keep analysts in control.
</p>
