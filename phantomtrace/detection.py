from __future__ import annotations

import re

import pandas as pd


SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".zip", ".tk", ".ru")
PHISHING_WORDS = ("free", "verify", "login", "password", "scholarship", "urgent", "claim")
MALWARE_WORDS = (".exe", ".scr", ".bat", ".cmd", ".ps1", "malware", "payload", "trojan")
SENSITIVE_WORDS = ("password", "credential", "secret", "token", "private", "wallet")


def detect_suspicious_events(events: pd.DataFrame) -> pd.DataFrame:
    if events.empty:
        return events.assign(
            threat_type=[],
            risk_level=[],
            risk_score=[],
            detection_reason=[],
            is_suspicious=[],
        )

    detected_rows = []
    for _, row in events.iterrows():
        threat_type, risk, score, reason = classify_event(row)
        detected = row.to_dict()
        detected.update(
            {
                "threat_type": threat_type,
                "risk_level": risk,
                "risk_score": score,
                "detection_reason": reason,
                "is_suspicious": score >= 35,
            }
        )
        detected_rows.append(detected)

    detected = pd.DataFrame(detected_rows)
    detected = _detect_failed_login_bursts(detected)
    return detected


def classify_event(row: pd.Series) -> tuple[str, str, int, str]:
    blob = " ".join(
        str(row.get(column, "")).lower()
        for column in ["event_type", "action", "target", "details"]
    )

    if row.get("event_type", "").lower() == "browser":
        if any(tld in blob for tld in SUSPICIOUS_TLDS) and any(word in blob for word in PHISHING_WORDS):
            return "Phishing Attempt", "HIGH", 85, "Suspicious domain and phishing-like wording found."
        if any(tld in blob for tld in SUSPICIOUS_TLDS):
            return "Suspicious URL", "MEDIUM", 60, "Untrusted or unusual domain extension found."

    if row.get("event_type", "").lower() == "file":
        if any(word in blob for word in MALWARE_WORDS):
            return "Malware Activity", "HIGH", 80, "Executable or malware-like file activity detected."
        if any(word in blob for word in SENSITIVE_WORDS):
            return "Sensitive File Access", "HIGH", 78, "Access to credential or secret-related file detected."

    if row.get("event_type", "").lower() == "login":
        if re.search(r"failed|invalid|denied", blob):
            return "Credential Attack", "MEDIUM", 55, "Failed login activity detected."
        if re.search(r"success|logged in|accepted", blob) and _looks_external(row.get("ip_address", "")):
            return "Suspicious Successful Login", "HIGH", 82, "Successful login from a public or unfamiliar IP address."

    if row.get("event_type", "").lower() == "network":
        if re.search(r"beacon|c2|command|exfil|unusual", blob):
            return "Network Anomaly", "HIGH", 76, "Network behavior matches suspicious communication pattern."

    return "Normal Activity", "LOW", 10, "No strong suspicious indicator found."


def _looks_external(ip_address: str) -> bool:
    ip = str(ip_address)
    return bool(ip and not ip.startswith(("10.", "192.168.", "172.16.", "127.")))


def _detect_failed_login_bursts(events: pd.DataFrame) -> pd.DataFrame:
    login_events = events[events["event_type"].str.lower().eq("login")]
    failed = login_events[
        login_events["action"].str.lower().str.contains("failed", na=False)
        | login_events["details"].str.lower().str.contains("failed|invalid|denied", regex=True, na=False)
    ]

    if failed.empty:
        return events

    for user, group in failed.groupby("user"):
        group = group.sort_values("timestamp")
        for _, row in group.iterrows():
            window_start = row["timestamp"] - pd.Timedelta(minutes=5)
            burst_count = int(group[(group["timestamp"] >= window_start) & (group["timestamp"] <= row["timestamp"])].shape[0])
            if burst_count >= 2:
                mask = events["event_id"].eq(row["event_id"])
                events.loc[mask, "risk_level"] = "HIGH"
                events.loc[mask, "risk_score"] = 88
                events.loc[mask, "threat_type"] = "Credential Attack"
                events.loc[mask, "detection_reason"] = f"{burst_count} failed login attempts within 5 minutes for {user}."
                events.loc[mask, "is_suspicious"] = True

    return events
