from __future__ import annotations

import pandas as pd


ACTION_TEMPLATES = {
    "Phishing Attempt": "User visited a suspicious phishing website",
    "Suspicious URL": "User accessed an unusual or suspicious URL",
    "Malware Activity": "Possible malware or executable file activity occurred",
    "Credential Attack": "Multiple failed login attempts suggest a credential attack",
    "Suspicious Successful Login": "A suspicious successful login was identified",
    "Sensitive File Access": "Sensitive password or credential-related file was accessed",
    "Network Anomaly": "Suspicious network communication was observed",
}


def reconstruct_timeline(events: pd.DataFrame) -> pd.DataFrame:
    suspicious = events[events["is_suspicious"]].sort_values("timestamp").copy()
    if suspicious.empty:
        return pd.DataFrame(columns=["time", "event_id", "incident_step", "risk_level", "evidence"])

    rows = []
    for _, event in suspicious.iterrows():
        threat_type = event["threat_type"]
        step = ACTION_TEMPLATES.get(threat_type, threat_type)
        rows.append(
            {
                "time": event["timestamp"].strftime("%H:%M:%S"),
                "event_id": event["event_id"],
                "incident_step": step,
                "risk_level": event["risk_level"],
                "evidence": f"{event['target']} - {event['details']}".strip(" -"),
            }
        )

    return pd.DataFrame(rows)


def summarize_incident(timeline: pd.DataFrame) -> str:
    if timeline.empty:
        return "No high-confidence suspicious incident sequence was reconstructed."

    first = timeline.iloc[0]["incident_step"].lower()
    last = timeline.iloc[-1]["incident_step"].lower()
    return (
        f"PhantomTrace reconstructed a {len(timeline)}-step incident sequence. "
        f"It appears to begin when {first} and ends with {last}."
    )
