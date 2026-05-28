from __future__ import annotations

import pandas as pd


RISK_WEIGHTS = {"LOW": 10, "MEDIUM": 45, "HIGH": 80}


def calculate_threat_score(events: pd.DataFrame) -> dict:
    if events.empty:
        return {"score": 0, "level": "LOW", "high": 0, "medium": 0, "low": 0}

    suspicious = events[events["is_suspicious"]]
    if suspicious.empty:
        return {"score": 8, "level": "LOW", "high": 0, "medium": 0, "low": len(events)}

    weighted = suspicious["risk_level"].map(RISK_WEIGHTS).fillna(20)
    density_bonus = min(15, int((len(suspicious) / max(len(events), 1)) * 25))
    score = min(100, int(weighted.mean() + density_bonus))

    if score >= 75:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "score": score,
        "level": level,
        "high": int((suspicious["risk_level"] == "HIGH").sum()),
        "medium": int((suspicious["risk_level"] == "MEDIUM").sum()),
        "low": int((events["risk_level"] == "LOW").sum()),
    }


def threat_type_summary(events: pd.DataFrame) -> pd.DataFrame:
    suspicious = events[events["is_suspicious"]]
    if suspicious.empty:
        return pd.DataFrame(columns=["Threat Type", "Risk", "Events"])

    summary = (
        suspicious.groupby(["threat_type", "risk_level"])
        .size()
        .reset_index(name="Events")
        .sort_values(["risk_level", "Events"], ascending=[True, False])
    )
    return summary.rename(columns={"threat_type": "Threat Type", "risk_level": "Risk"})
