from __future__ import annotations

import pandas as pd


def analyze_user_behavior(events: pd.DataFrame) -> list[dict[str, str | int]]:
    if events.empty:
        return []

    rows: list[dict[str, str | int]] = []
    for user, group in events.groupby("user"):
        if not user:
            continue
        suspicious_count = int(group["is_suspicious"].sum()) if "is_suspicious" in group else 0
        external_ip_count = int((~group["ip_address"].str.startswith(("10.", "192.168.", "172.16.", "127."), na=False)).sum())
        off_hour_count = int((group["timestamp"].dt.hour.lt(8) | group["timestamp"].dt.hour.gt(18)).sum())
        unique_targets = int(group["target"].nunique())
        score = min(100, suspicious_count * 18 + external_ip_count * 10 + off_hour_count * 8 + unique_targets * 2)
        if score >= 70:
            risk = "HIGH"
        elif score >= 35:
            risk = "MEDIUM"
        else:
            risk = "LOW"
        rows.append(
            {
                "user": user,
                "risk": risk,
                "score": score,
                "suspicious_events": suspicious_count,
                "external_ips": external_ip_count,
                "off_hour_events": off_hour_count,
                "unique_targets": unique_targets,
            }
        )

    return sorted(rows, key=lambda item: item["score"], reverse=True)


def predictive_risk(events: pd.DataFrame) -> list[dict[str, str | int]]:
    forecasts = []
    for row in analyze_user_behavior(events):
        score = min(100, int(row["score"]) + int(row["suspicious_events"]) * 5)
        if score >= 75:
            prediction = "Likely active compromise if activity continues"
        elif score >= 45:
            prediction = "Elevated risk; monitor and verify account activity"
        else:
            prediction = "Normal baseline risk"
        forecasts.append({**row, "forecast_score": score, "prediction": prediction})
    return forecasts
