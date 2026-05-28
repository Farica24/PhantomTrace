from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

import pandas as pd


REQUIRED_COLUMNS = [
    "timestamp",
    "source",
    "user",
    "event_type",
    "action",
    "target",
    "details",
    "ip_address",
]


@dataclass(frozen=True)
class PreprocessResult:
    events: pd.DataFrame
    warnings: list[str]


def _normalise_columns(frame: pd.DataFrame) -> pd.DataFrame:
    renamed = {
        column: column.strip().lower().replace(" ", "_")
        for column in frame.columns
    }
    return frame.rename(columns=renamed)


def load_uploaded_csvs(files: Iterable) -> PreprocessResult:
    frames: list[pd.DataFrame] = []
    warnings: list[str] = []

    for file in files:
        try:
            frame = pd.read_csv(file)
            frame["source_file"] = getattr(file, "name", "uploaded_log.csv")
            frames.append(frame)
        except Exception as exc:  # pragma: no cover - UI feedback path
            warnings.append(f"Could not read {getattr(file, 'name', 'uploaded file')}: {exc}")

    if not frames:
        return PreprocessResult(pd.DataFrame(columns=REQUIRED_COLUMNS), warnings)

    return preprocess_events(pd.concat(frames, ignore_index=True), warnings)


def load_sample_events(path: str) -> PreprocessResult:
    return preprocess_events(pd.read_csv(path), [])


def preprocess_events(frame: pd.DataFrame, warnings: list[str] | None = None) -> PreprocessResult:
    warnings = warnings or []
    frame = _normalise_columns(frame.copy())

    for column in REQUIRED_COLUMNS:
        if column not in frame.columns:
            frame[column] = ""
            warnings.append(f"Missing column '{column}' was created with empty values.")

    frame = frame[REQUIRED_COLUMNS + [c for c in frame.columns if c not in REQUIRED_COLUMNS]]
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], errors="coerce")
    invalid_timestamps = int(frame["timestamp"].isna().sum())
    if invalid_timestamps:
        warnings.append(f"{invalid_timestamps} event(s) had invalid timestamps and were removed.")
        frame = frame.dropna(subset=["timestamp"])

    text_columns = ["source", "user", "event_type", "action", "target", "details", "ip_address"]
    for column in text_columns:
        frame[column] = frame[column].fillna("").astype(str).str.strip()

    frame = frame.sort_values("timestamp").reset_index(drop=True)
    frame["event_id"] = [f"EVT-{index + 1:04d}" for index in range(len(frame))]
    return PreprocessResult(frame, warnings)
