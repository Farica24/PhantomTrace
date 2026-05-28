from __future__ import annotations

import hashlib
import re


KNOWN_BAD_DOMAINS = {
    "malware-download.xyz": "Malware distribution domain",
    "scholarship-free-login.com": "Phishing credential-harvesting pattern",
    "free-login-verify.top": "Fake login verification domain",
}

KNOWN_BAD_IPS = {
    "203.0.113.44": "Repeated suspicious authentication source",
    "198.51.100.20": "Suspicious outbound beacon endpoint",
}

SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".zip", ".tk", ".ru")


def reputation_lookup(iocs: dict[str, list[str]]) -> list[dict[str, str | int]]:
    rows: list[dict[str, str | int]] = []

    for url in iocs.get("urls", []):
        normalized = re.sub(r"^https?://", "", url).split("/")[0].lower()
        if normalized in KNOWN_BAD_DOMAINS:
            verdict, confidence, reason = "MALICIOUS", 95, KNOWN_BAD_DOMAINS[normalized]
        elif normalized.endswith(SUSPICIOUS_TLDS):
            verdict, confidence, reason = "SUSPICIOUS", 70, "Unusual high-risk domain extension"
        else:
            verdict, confidence, reason = "UNKNOWN", 35, "No local threat-intel match"
        rows.append({"indicator": url, "type": "domain", "verdict": verdict, "confidence": confidence, "reason": reason})

    for ip in iocs.get("ips", []):
        if ip in KNOWN_BAD_IPS:
            verdict, confidence, reason = "MALICIOUS", 90, KNOWN_BAD_IPS[ip]
        elif not ip.startswith(("10.", "192.168.", "172.16.", "127.")):
            verdict, confidence, reason = "SUSPICIOUS", 60, "External IP observed in investigation"
        else:
            verdict, confidence, reason = "INTERNAL", 25, "Private/internal address"
        rows.append({"indicator": ip, "type": "ip", "verdict": verdict, "confidence": confidence, "reason": reason})

    for file_name in iocs.get("files", []):
        file_hash = hashlib.sha256(file_name.lower().encode("utf-8")).hexdigest()[:16]
        verdict = "SUSPICIOUS" if file_name.lower().endswith((".exe", ".scr", ".bat", ".ps1")) else "OBSERVED"
        confidence = 72 if verdict == "SUSPICIOUS" else 30
        rows.append(
            {
                "indicator": file_name,
                "type": "file",
                "verdict": verdict,
                "confidence": confidence,
                "reason": f"Demo hash: {file_hash}",
            }
        )

    return rows
