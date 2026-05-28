from __future__ import annotations

from pathlib import Path

import pandas as pd

from phantomtrace.database import fetch_live_events, insert_live_event
from phantomtrace.preprocessing import REQUIRED_COLUMNS


def ingest_realtime_csv(db_path: Path, csv_path: Path) -> int:
    """Import new rows from a CSV stream into the live event database.

    This gives the project a realistic real-time demo path: another process,
    endpoint simulator, or admin can append rows to realtime_events.csv and
    PhantomTrace will ingest unseen records on dashboard refresh.
    """
    if not csv_path.exists():
        return 0

    try:
        frame = pd.read_csv(csv_path)
    except Exception:
        return 0

    if frame.empty:
        return 0

    for column in REQUIRED_COLUMNS:
        if column not in frame.columns:
            frame[column] = ""

    current = fetch_live_events(db_path)
    seen = set()
    if not current.empty:
        seen = {
            _event_fingerprint(row)
            for row in current[REQUIRED_COLUMNS].fillna("").astype(str).to_dict("records")
        }

    imported = 0
    for row in frame[REQUIRED_COLUMNS].fillna("").astype(str).to_dict("records"):
        fingerprint = _event_fingerprint(row)
        if fingerprint in seen:
            continue
        insert_live_event(db_path, row)
        seen.add(fingerprint)
        imported += 1

    return imported


def _event_fingerprint(row: dict[str, str]) -> str:
    return "|".join(str(row.get(column, "")).strip() for column in REQUIRED_COLUMNS)