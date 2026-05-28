from __future__ import annotations

import re
from collections import Counter

import pandas as pd


URL_PATTERN = re.compile(r"\b(?:https?://)?(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s,]*)?")
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FILE_PATTERN = re.compile(r"\b[\w.-]+\.(?:exe|dll|bat|cmd|ps1|zip|xlsx|docx|pdf|scr)\b", re.IGNORECASE)

MITRE_MAP = {
    "Phishing Attempt": ("Initial Access", "T1566", "Phishing"),
    "Suspicious URL": ("Initial Access", "T1189", "Drive-by Compromise"),
    "Malware Activity": ("Execution", "T1204", "User Execution"),
    "Credential Attack": ("Credential Access", "T1110", "Brute Force"),
    "Suspicious Successful Login": ("Initial Access", "T1078", "Valid Accounts"),
    "Sensitive File Access": ("Collection", "T1005", "Data from Local System"),
    "Network Anomaly": ("Command and Control", "T1071", "Application Layer Protocol"),
}

RECOMMENDATIONS = {
    "Phishing Attempt": "Block the domain, notify affected users, and run phishing awareness checks.",
    "Suspicious URL": "Review browser history, block the suspicious domain, and scan the endpoint.",
    "Malware Activity": "Isolate the system, quarantine the file, and perform endpoint malware scanning.",
    "Credential Attack": "Force password reset, review authentication logs, and enable MFA.",
    "Suspicious Successful Login": "Invalidate active sessions, rotate credentials, and verify account ownership.",
    "Sensitive File Access": "Check file permissions, preserve evidence, and verify whether data was copied.",
    "Network Anomaly": "Block suspicious outbound traffic and inspect firewall or proxy logs.",
}


def extract_iocs(events: pd.DataFrame) -> dict[str, list[str]]:
    text = " ".join(
        events[column].fillna("").astype(str).str.cat(sep=" ")
        for column in ["target", "details", "ip_address"]
        if column in events.columns
    )

    return {
        "urls": sorted(set(URL_PATTERN.findall(text))),
        "ips": sorted(set(IP_PATTERN.findall(text))),
        "files": sorted(set(FILE_PATTERN.findall(text))),
    }


def map_mitre_techniques(events: pd.DataFrame) -> list[dict[str, str | int]]:
    suspicious = events[events["is_suspicious"]]
    rows = []
    for threat_type, count in Counter(suspicious["threat_type"]).items():
        tactic, technique_id, technique = MITRE_MAP.get(
            threat_type,
            ("Discovery", "T1087", "Account Discovery"),
        )
        rows.append(
            {
                "threat_type": threat_type,
                "tactic": tactic,
                "technique_id": technique_id,
                "technique": technique,
                "events": int(count),
            }
        )
    return rows


def build_recommendations(events: pd.DataFrame) -> list[str]:
    suspicious = events[events["is_suspicious"]]
    recommendations = []
    for threat_type in suspicious["threat_type"].drop_duplicates():
        recommendation = RECOMMENDATIONS.get(threat_type)
        if recommendation:
            recommendations.append(recommendation)

    if not recommendations:
        recommendations.append("Continue monitoring and preserve logs for future comparison.")
    return recommendations


def calculate_confidence(events: pd.DataFrame) -> int:
    suspicious = events[events["is_suspicious"]]
    if suspicious.empty:
        return 20

    event_type_count = suspicious["event_type"].nunique()
    high_count = int((suspicious["risk_level"] == "HIGH").sum())
    timeline_span = suspicious["timestamp"].max() - suspicious["timestamp"].min()
    span_bonus = 15 if timeline_span <= pd.Timedelta(minutes=30) else 6
    confidence = 35 + min(25, event_type_count * 7) + min(25, high_count * 4) + span_bonus
    return min(98, int(confidence))


def build_case_summary(case_context: dict[str, str], score: dict, confidence: int) -> dict[str, str | int]:
    return {
        "case_id": case_context.get("case_id") or "PT-CASE-001",
        "investigator": case_context.get("investigator") or "College Cybersecurity Cell",
        "asset": case_context.get("asset") or "Lab System",
        "department": case_context.get("department") or "Computer Science Department",
        "risk_level": score["level"],
        "confidence": confidence,
    }
