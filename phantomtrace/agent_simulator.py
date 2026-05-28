from __future__ import annotations

import random
from datetime import datetime


EVENTS = [
    {
        "event_type": "browser",
        "action": "visited",
        "target": "free-login-verify.top",
        "details": "Student opened fake verification page from lab browser",
        "ip_address": "192.168.1.22",
    },
    {
        "event_type": "file",
        "action": "downloaded",
        "target": "security_update.exe",
        "details": "Unknown executable downloaded by browser",
        "ip_address": "192.168.1.22",
    },
    {
        "event_type": "login",
        "action": "failed",
        "target": "student_portal",
        "details": "Failed login attempt from unfamiliar IP",
        "ip_address": "203.0.113.44",
    },
    {
        "event_type": "network",
        "action": "connected",
        "target": "198.51.100.20",
        "details": "Unusual outbound beacon traffic",
        "ip_address": "192.168.1.22",
    },
]


def generate_agent_event(asset: str = "CS-LAB-PC-12") -> dict[str, str]:
    event = random.choice(EVENTS).copy()
    event.update(
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "source": f"endpoint_agent:{asset}",
            "user": random.choice(["student01", "student02", "lab_guest"]),
        }
    )
    return event
