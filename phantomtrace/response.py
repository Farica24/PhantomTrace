from __future__ import annotations

import hashlib

import pandas as pd


def generate_alerts(events: pd.DataFrame, asset: str) -> list[dict[str, str]]:
    suspicious = events[events["is_suspicious"]].copy()
    alerts: list[dict[str, str]] = []

    for _, event in suspicious.iterrows():
        key_source = f"{event['event_id']}|{event['timestamp']}|{event['threat_type']}|{event['target']}"
        alert_key = hashlib.sha1(key_source.encode("utf-8")).hexdigest()[:12].upper()
        alerts.append(
            {
                "alert_key": alert_key,
                "event_id": str(event["event_id"]),
                "timestamp": str(event["timestamp"]),
                "severity": str(event["risk_level"]),
                "threat_type": str(event["threat_type"]),
                "user": str(event["user"]),
                "asset": asset,
                "target": str(event["target"]),
                "reason": str(event["detection_reason"]),
            }
        )

    return alerts


def build_response_playbook(score: dict, alerts: pd.DataFrame) -> list[dict[str, str]]:
    if alerts.empty:
        return [
            {
                "phase": "Monitor",
                "action": "Continue collecting endpoint and authentication logs.",
                "owner": "Lab Admin",
            }
        ]

    high_count = int((alerts["severity"] == "HIGH").sum())
    playbook = [
        {
            "phase": "Triage",
            "action": "Review high severity alerts and confirm affected user/system.",
            "owner": "SOC Analyst",
        },
        {
            "phase": "Containment",
            "action": "Temporarily isolate the affected lab system if malware or credential compromise is suspected.",
            "owner": "Network Admin",
        },
        {
            "phase": "Credential Safety",
            "action": "Force password reset and review recent student portal sessions.",
            "owner": "Portal Admin",
        },
        {
            "phase": "Evidence Preservation",
            "action": "Export the investigation report and preserve logs for disciplinary or cyber cell review.",
            "owner": "Investigator",
        },
    ]

    if score["level"] == "HIGH" or high_count >= 3:
        playbook.insert(
            1,
            {
                "phase": "Emergency Alert",
                "action": "Notify the college cybersecurity cell and freeze risky account activity.",
                "owner": "Security Lead",
            },
        )

    return playbook
