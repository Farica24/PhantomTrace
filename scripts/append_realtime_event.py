from __future__ import annotations

import csv
import random
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CSV_PATH = ROOT / "realtime_events.csv"

EVENTS = [
    ["endpoint_agent:CS-LAB-PC-12", "student01", "browser", "visited", "free-login-verify.top", "Student opened fake login verification page", "192.168.1.22"],
    ["endpoint_agent:CS-LAB-PC-12", "student01", "file", "downloaded", "security_update.exe", "Unknown executable downloaded from suspicious website", "192.168.1.22"],
    ["auth_log", "student01", "login", "failed", "student_portal", "Failed login attempt from unfamiliar IP", "203.0.113.44"],
    ["network_sensor", "student01", "network", "connected", "198.51.100.20", "Unusual outbound beacon traffic", "192.168.1.22"],
    ["file_monitor", "student01", "file", "accessed", "passwords.xlsx", "Sensitive password-related file accessed", "192.168.1.22"],
]


def main() -> None:
    CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not CSV_PATH.exists():
        CSV_PATH.write_text("timestamp,source,user,event_type,action,target,details,ip_address\n", encoding="utf-8")

    row = [datetime.now().strftime("%Y-%m-%d %H:%M:%S"), *random.choice(EVENTS)]
    with CSV_PATH.open("a", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerow(row)
    print("Added real-time event:", row)


if __name__ == "__main__":
    main()
