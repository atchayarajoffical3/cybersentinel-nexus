
from database.db_manager import (
    initialize_database,
    save_incident,
    save_decision,
    get_incident_history,
    get_decision_history,
    get_incident_events
)


def test_database_initialization(tmp_path):
    db_path = tmp_path / "test.db"

    initialize_database(db_path=db_path)

    assert db_path.exists()


def test_save_and_retrieve_incident(tmp_path):
    db_path = tmp_path / "test.db"

    initialize_database(db_path=db_path)

    incident_id = save_incident(
        risk_score=85,
        severity="CRITICAL",
        event_count=1,
        summary={"description": "Test incident"},
        db_path=db_path
    )

    incidents = get_incident_history(db_path=db_path)

    assert len(incidents) == 1
    assert incidents[0]["incident_id"] == incident_id
    assert incidents[0]["risk_score"] == 85


def test_save_analyst_decision(tmp_path):
    db_path = tmp_path / "test.db"

    initialize_database(db_path=db_path)

    incident_id = save_incident(
        risk_score=70,
        severity="HIGH",
        db_path=db_path
    )

    save_decision(
        incident_id=incident_id,
        decision="APPROVED",
        analyst="test_analyst",
        db_path=db_path
    )

    decisions = get_decision_history(
        incident_id=incident_id,
        db_path=db_path
    )

    assert len(decisions) == 1
    assert decisions[0]["decision"] == "APPROVED"
    assert decisions[0]["response_status"] == "SIMULATED"


def test_invalid_decision_is_rejected(tmp_path):
    db_path = tmp_path / "test.db"

    initialize_database(db_path=db_path)

    incident_id = save_incident(
        risk_score=50,
        severity="MEDIUM",
        db_path=db_path
    )

    try:
        save_decision(
            incident_id=incident_id,
            decision="EXECUTE",
            db_path=db_path
        )
        assert False, "Invalid decision should be rejected."

    except ValueError:
        assert True


def test_incident_event_evidence_is_saved(tmp_path):
    db_path = tmp_path / "test.db"

    initialize_database(db_path=db_path)

    events = [{
        "timestamp": "2026-12-16 09:00:00",
        "source_ip": "172.16.5.20",
        "username": "admin",
        "event_type": "failed_login",
        "asset": "admin-console"
    }]

    incident_id = save_incident(
        risk_score=85,
        severity="CRITICAL",
        event_count=1,
        events=events,
        db_path=db_path
    )

    saved_events = get_incident_events(
        incident_id,
        db_path=db_path
    )

    assert len(saved_events) == 1
    assert saved_events[0]["source_ip"] == "172.16.5.20"
