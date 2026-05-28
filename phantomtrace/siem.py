from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pandas as pd


def export_siem_bundle(path: Path, events: pd.DataFrame, alerts: pd.DataFrame) -> dict[str, str | int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "event_count": int(len(events)),
        "alert_count": int(len(alerts)),
        "events": events.astype(str).to_dict("records"),
        "alerts": alerts.astype(str).to_dict("records") if not alerts.empty else [],
    }
    export_path = path / f"phantomtrace_siem_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    export_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {"path": str(export_path), "event_count": payload["event_count"], "alert_count": payload["alert_count"]}
