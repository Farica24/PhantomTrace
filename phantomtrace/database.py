from __future__ import annotations

import sqlite3
from pathlib import Path

import pandas as pd


LIVE_EVENT_COLUMNS = [
    "timestamp",
    "source",
    "user",
    "event_type",
    "action",
    "target",
    "details",
    "ip_address",
]


def init_database(db_path: Path) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS live_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                user TEXT NOT NULL,
                event_type TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                alert_key TEXT PRIMARY KEY,
                event_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                user TEXT NOT NULL,
                asset TEXT NOT NULL,
                target TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                investigator TEXT NOT NULL,
                asset TEXT NOT NULL,
                department TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS response_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action_type TEXT NOT NULL,
                target TEXT NOT NULL,
                owner TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'SIMULATED',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )


def insert_live_event(db_path: Path, event: dict[str, str]) -> None:
    init_database(db_path)
    values = {column: event.get(column, "") for column in LIVE_EVENT_COLUMNS}
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO live_events
            (timestamp, source, user, event_type, action, target, details, ip_address)
            VALUES (:timestamp, :source, :user, :event_type, :action, :target, :details, :ip_address)
            """,
            values,
        )


def fetch_live_events(db_path: Path) -> pd.DataFrame:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        frame = pd.read_sql_query(
            """
            SELECT timestamp, source, user, event_type, action, target, details, ip_address, created_at
            FROM live_events
            ORDER BY timestamp ASC, id ASC
            """,
            conn,
        )

    for column in LIVE_EVENT_COLUMNS:
        if column not in frame.columns:
            frame[column] = ""
    return frame


def clear_live_events(db_path: Path) -> None:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute("DELETE FROM live_events")


def upsert_case(db_path: Path, case_summary: dict[str, str | int], status: str = "OPEN") -> None:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO cases (case_id, investigator, asset, department, status, updated_at)
            VALUES (:case_id, :investigator, :asset, :department, :status, CURRENT_TIMESTAMP)
            ON CONFLICT(case_id) DO UPDATE SET
                investigator = excluded.investigator,
                asset = excluded.asset,
                department = excluded.department,
                status = excluded.status,
                updated_at = CURRENT_TIMESTAMP
            """,
            {
                "case_id": str(case_summary.get("case_id", "PT-CASE-001")),
                "investigator": str(case_summary.get("investigator", "College Cybersecurity Cell")),
                "asset": str(case_summary.get("asset", "Lab System")),
                "department": str(case_summary.get("department", "Computer Science Department")),
                "status": status,
            },
        )


def fetch_cases(db_path: Path) -> pd.DataFrame:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        return pd.read_sql_query(
            """
            SELECT case_id, investigator, asset, department, status, updated_at
            FROM cases
            ORDER BY updated_at DESC
            """,
            conn,
        )


def update_case_status(db_path: Path, case_id: str, status: str) -> None:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            UPDATE cases
            SET status = ?, updated_at = CURRENT_TIMESTAMP
            WHERE case_id = ?
            """,
            (status, case_id),
        )


def sync_alerts(db_path: Path, alerts: list[dict[str, str]]) -> None:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        for alert in alerts:
            conn.execute(
                """
                INSERT INTO alerts
                (alert_key, event_id, timestamp, severity, threat_type, user, asset, target, reason)
                VALUES (:alert_key, :event_id, :timestamp, :severity, :threat_type, :user, :asset, :target, :reason)
                ON CONFLICT(alert_key) DO NOTHING
                """,
                alert,
            )


def fetch_alerts(db_path: Path) -> pd.DataFrame:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        return pd.read_sql_query(
            """
            SELECT alert_key, event_id, timestamp, severity, threat_type, user, asset, target, reason, status, created_at
            FROM alerts
            ORDER BY
                CASE severity WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END,
                created_at DESC
            """,
            conn,
        )


def update_alert_status(db_path: Path, alert_key: str, status: str) -> None:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE alerts SET status = ? WHERE alert_key = ?", (status, alert_key))


def insert_response_action(db_path: Path, action_type: str, target: str, owner: str = "Security Lead") -> None:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO response_actions (action_type, target, owner)
            VALUES (?, ?, ?)
            """,
            (action_type, target, owner),
        )


def fetch_response_actions(db_path: Path) -> pd.DataFrame:
    init_database(db_path)
    with sqlite3.connect(db_path) as conn:
        return pd.read_sql_query(
            """
            SELECT id, action_type, target, owner, status, created_at
            FROM response_actions
            ORDER BY created_at DESC
            """,
            conn,
        )
