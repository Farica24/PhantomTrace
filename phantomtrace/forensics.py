from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path

import pandas as pd


def hash_dataframe(frame: pd.DataFrame) -> str:
    canonical = frame.astype(str).to_csv(index=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def preserve_evidence(path: Path, case_id: str, events: pd.DataFrame, report: str) -> dict[str, str | int]:
    path.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    evidence_hash = hash_dataframe(events)
    report_hash = hashlib.sha256(report.encode("utf-8")).hexdigest()
    manifest = (
        f"case_id={case_id}\n"
        f"preserved_at={datetime.now().isoformat(timespec='seconds')}\n"
        f"event_count={len(events)}\n"
        f"evidence_sha256={evidence_hash}\n"
        f"report_sha256={report_hash}\n"
    )
    manifest_path = path / f"{case_id}_{timestamp}_chain_of_custody.txt"
    manifest_path.write_text(manifest, encoding="utf-8")
    return {
        "path": str(manifest_path),
        "event_count": int(len(events)),
        "evidence_hash": evidence_hash,
        "report_hash": report_hash,
    }
