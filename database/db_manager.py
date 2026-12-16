
import json
import sqlite3
import uuid

from datetime import datetime, timezone
from pathlib import Path


# Project root directory
BASE_DIR = Path(__file__).resolve().parent.parent

# SQLite database file
DEFAULT_DB_PATH = BASE_DIR / "cybersentinel.db"

# SQL schema file
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def get_connection(db_path=None):
    """
    Create and return a SQLite database connection.
    """

    path = Path(db_path) if db_path else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(path))
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_database(db_path=None):
    """
    Create database tables using schema.sql.
    """

    if not SCHEMA_PATH.exists():
        raise FileNotFoundError(
            f"Database schema not found: {SCHEMA_PATH}"
        )

    connection = get_connection(db_path)

    try:
        with open(SCHEMA_PATH, "r", encoding="utf-8") as file:
            schema = file.read()

        connection.executescript(schema)
        connection.commit()

    finally:
        connection.close()


def save_incident(
    risk_score,
    severity,
    event_count=0,
    summary=None,
    events=None,
    incident_id=None,
    db_path=None
):
    """
    Save an incident and its associated event evidence.

    Returns the incident ID.
    """

    incident_id = incident_id or str(uuid.uuid4())

    created_at = datetime.now(timezone.utc).isoformat()

    summary = summary or {}
    events = events or []

    connection = get_connection(db_path)

    try:
        connection.execute(
            """
            INSERT INTO incidents (
                incident_id,
                created_at,
                risk_score,
                severity,
                event_count,
                summary
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                created_at,
                int(risk_score),
                str(severity),
                int(event_count),
                json.dumps(summary, default=str)
            )
        )

        for event in events:
            connection.execute(
                """
                INSERT INTO incident_events (
                    incident_id,
                    event_timestamp,
                    source_ip,
                    username,
                    event_type,
                    asset
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    str(event.get("timestamp", "")),
                    str(event.get("source_ip", "")),
                    str(event.get("username", "")),
                    str(event.get("event_type", "")),
                    str(event.get("asset", ""))
                )
            )

        connection.commit()
        return incident_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def save_decision(
    incident_id,
    decision,
    analyst="demo_analyst",
    db_path=None
):
    """
    Save an analyst's approval or rejection.

    This records a decision only. It does not execute
    any real security response.
    """

    decision = str(decision).upper()

    if decision not in ("APPROVED", "REJECTED"):
        raise ValueError(
            "Decision must be APPROVED or REJECTED."
        )

    decision_time = datetime.now(timezone.utc).isoformat()

    connection = get_connection(db_path)

    try:
        cursor = connection.execute(
            """
            INSERT INTO analyst_decisions (
                incident_id,
                decision,
                analyst,
                decision_time,
                response_status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                decision,
                analyst,
                decision_time,
                "SIMULATED"
            )
        )

        connection.commit()
        return cursor.lastrowid

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_incident_history(limit=100, db_path=None):
    """
    Retrieve the latest incidents.
    """

    connection = get_connection(db_path)

    try:
        rows = connection.execute(
            """
            SELECT *
            FROM incidents
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (int(limit),)
        ).fetchall()

        results = []

        for row in rows:
            item = dict(row)
            item["summary"] = json.loads(item["summary"])
            results.append(item)

        return results

    finally:
        connection.close()


def get_decision_history(incident_id=None, limit=100, db_path=None):
    """
    Retrieve analyst decisions.
    Optionally filter by incident ID.
    """

    connection = get_connection(db_path)

    try:
        if incident_id:
            rows = connection.execute(
                """
                SELECT *
                FROM analyst_decisions
                WHERE incident_id = ?
                ORDER BY decision_time DESC
                LIMIT ?
                """,
                (incident_id, int(limit))
            ).fetchall()

        else:
            rows = connection.execute(
                """
                SELECT *
                FROM analyst_decisions
                ORDER BY decision_time DESC
                LIMIT ?
                """,
                (int(limit),)
            ).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def get_incident_events(incident_id, db_path=None):
    """
    Retrieve event evidence for one incident.
    """

    connection = get_connection(db_path)

    try:
        rows = connection.execute(
            """
            SELECT *
            FROM incident_events
            WHERE incident_id = ?
            ORDER BY event_timestamp
            """,
            (incident_id,)
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def delete_incident(incident_id, db_path=None):
    """
    Delete an incident and its linked records.

    Linked decisions and events are deleted through
    the foreign-key cascade.
    """

    connection = get_connection(db_path)

    try:
        cursor = connection.execute(
            """
            DELETE FROM incidents
            WHERE incident_id = ?
            """,
            (incident_id,)
        )

        connection.commit()
        return cursor.rowcount > 0

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
