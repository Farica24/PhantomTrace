from __future__ import annotations

import pandas as pd


def build_markdown_report(
    events: pd.DataFrame,
    timeline: pd.DataFrame,
    summary: pd.DataFrame,
    score: dict,
    incident_summary: str,
    case_summary: dict | None = None,
    iocs: dict | None = None,
    mitre_rows: list[dict] | None = None,
    recommendations: list[str] | None = None,
) -> str:
    case_summary = case_summary or {}
    iocs = iocs or {"urls": [], "ips": [], "files": []}
    mitre_rows = mitre_rows or []
    recommendations = recommendations or []

    lines = [
        "# PhantomTrace Investigation Report",
        "",
        "## Case Details",
        f"- Case ID: {case_summary.get('case_id', 'PT-CASE-001')}",
        f"- Investigator: {case_summary.get('investigator', 'College Cybersecurity Cell')}",
        f"- Asset: {case_summary.get('asset', 'Lab System')}",
        f"- Department: {case_summary.get('department', 'Computer Science Department')}",
        f"- Timeline Confidence: {case_summary.get('confidence', 'N/A')}%",
        "",
        "## Executive Summary",
        incident_summary,
        "",
        f"Overall Threat Score: **{score['score']}% ({score['level']})**",
        "",
        "## Reconstructed Cyber Incident",
    ]

    if timeline.empty:
        lines.append("No suspicious timeline was reconstructed.")
    else:
        for _, row in timeline.iterrows():
            lines.append(f"- {row['time']} -> {row['incident_step']} ({row['risk_level']})")

    lines.extend(["", "## Threat Analysis"])
    if summary.empty:
        lines.append("No suspicious threat categories detected.")
    else:
        lines.append(_markdown_table(summary))

    suspicious = events[events["is_suspicious"]]
    lines.extend(["", "## Key Evidence"])
    if suspicious.empty:
        lines.append("No suspicious evidence found.")
    else:
        for _, row in suspicious.iterrows():
            lines.append(
                f"- {row['event_id']} | {row['timestamp']} | {row['threat_type']} | "
                f"{row['target']} | {row['detection_reason']}"
            )

    lines.extend(["", "## Indicators of Compromise"])
    lines.append(f"- URLs/Domains: {', '.join(iocs.get('urls', [])) or 'None'}")
    lines.append(f"- IP Addresses: {', '.join(iocs.get('ips', [])) or 'None'}")
    lines.append(f"- Files: {', '.join(iocs.get('files', [])) or 'None'}")

    lines.extend(["", "## MITRE ATT&CK Mapping"])
    if mitre_rows:
        lines.append(_markdown_table(pd.DataFrame(mitre_rows)))
    else:
        lines.append("No MITRE mapping generated.")

    lines.extend(["", "## Recommended Actions"])
    for recommendation in recommendations:
        lines.append(f"- {recommendation}")

    return "\n".join(lines)


def _markdown_table(frame: pd.DataFrame) -> str:
    headers = list(frame.columns)
    rows = ["| " + " | ".join(headers) + " |"]
    rows.append("| " + " | ".join(["---"] * len(headers)) + " |")
    for _, row in frame.iterrows():
        rows.append("| " + " | ".join(str(row[column]) for column in headers) + " |")
    return "\n".join(rows)
