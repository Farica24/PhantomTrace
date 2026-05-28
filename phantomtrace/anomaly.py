from __future__ import annotations

import pandas as pd


def add_ml_anomaly_scores(events: pd.DataFrame) -> pd.DataFrame:
    events = events.copy()
    events["ml_anomaly_score"] = 0.0
    events["ml_anomaly"] = False

    if len(events) < 5:
        return events

    try:
        from sklearn.ensemble import IsolationForest
    except Exception:
        return events

    features = pd.DataFrame(
        {
            "hour": events["timestamp"].dt.hour,
            "risk_score": events["risk_score"].astype(float),
            "is_public_ip": ~events["ip_address"].str.startswith(("10.", "192.168.", "172.16.", "127."), na=False),
            "target_length": events["target"].str.len(),
            "details_length": events["details"].str.len(),
        }
    ).fillna(0)

    model = IsolationForest(contamination=0.25, random_state=42)
    predictions = model.fit_predict(features)
    raw_scores = -model.score_samples(features)

    events["ml_anomaly_score"] = raw_scores.round(3)
    events["ml_anomaly"] = predictions == -1

    anomaly_mask = events["ml_anomaly"] & (events["risk_score"] < 70)
    events.loc[anomaly_mask, "risk_score"] = events.loc[anomaly_mask, "risk_score"] + 15
    events.loc[anomaly_mask & (events["risk_score"] >= 40), "risk_level"] = "MEDIUM"
    events.loc[anomaly_mask, "detection_reason"] = (
        events.loc[anomaly_mask, "detection_reason"] + " ML anomaly model also flagged this event."
    )
    events.loc[anomaly_mask & (events["risk_score"] >= 35), "is_suspicious"] = True
    return events
