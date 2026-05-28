# PhantomTrace

PhantomTrace is a cybersecurity and digital forensics dashboard that analyzes scattered digital evidence and reconstructs what suspicious activity probably happened on a system.

## Features

- Upload CSV evidence logs
- Simulate endpoint-agent events for lab systems
- Clean and normalize events
- Detect suspicious URLs, failed login bursts, malware-like downloads, suspicious successful logins, network anomalies, and sensitive file access
- Apply an Isolation Forest anomaly model when Scikit-learn is available
- Correlate related evidence by timestamp and user
- Reconstruct an attack timeline
- Calculate an overall threat score
- Visualize risk charts, timeline, event heatmap, and evidence graph
- Generate a downloadable investigation report
- Add manual real-time evidence from the dashboard
- Store live evidence in SQLite and include it in every investigation run
  Auto-ingest new rows from `realtime_events.csv` and refresh the dashboard every 5 seconds
- Generate real-time alert records from suspicious events
- Manage case status such as OPEN, INVESTIGATING, CONTAINED, and RESOLVED
- Show an incident response playbook for triage, containment, credential safety, and evidence preservation
- Record safe simulated response actions such as isolate asset, block domain, disable account, and force password reset
- Export a SIEM-compatible JSON bundle
- Preserve evidence hashes and chain-of-custody manifests
- Run user behavior analytics and predictive risk forecasting
- Use demo role-based access control for admin, investigator, and viewer roles
- Extract indicators of compromise such as domains, IPs, and suspicious files
- Map detected threats to MITRE ATT&CK tactics and techniques
- Generate containment and investigation recommendations
- Track case details such as case ID, investigator, asset, and department

## Tech Stack

- Frontend: Streamlit
- Backend: Python
- Data analysis: Pandas
- Visualization: Plotly
- Graph analysis: NetworkX
- ML-ready foundation: Scikit-learn

## Run

Streamlit version:

```bash
pip install -r requirements.txt
streamlit run app.py
```

Flask version:

```bash
pip install -r requirements.txt
python flask_app.py
```

Then open:

```text
http://127.0.0.1:5000
```
## Real-Time Monitoring Demo

The Flask dashboard auto-refreshes every 5 seconds and imports new rows from:

```text
realtime_events.csv
```

Append a row to that CSV while the server is running, and PhantomTrace will import it into the live evidence database, re-run detection, and update alerts/timeline on the next refresh.

Example row:

```csv
2026-05-23 10:30:00,endpoint_agent:CS-LAB-PC-12,student01,browser,visited,free-login-verify.top,Student opened fake login verification page,192.168.1.22
```

## CSV Format

Your uploaded CSV should contain these columns:

```text
timestamp, source, user, event_type, action, target, details, ip_address
```

Supported `event_type` values include:

- `browser`
- `login`
- `file`
- `network`

If no file is uploaded, PhantomTrace uses `data/sample_evidence_logs.csv` so the full dashboard works immediately.

## Future Scope

- Real-time monitoring
- SIEM integration
- Live packet monitoring
- Cloud forensic analysis
- AI-powered malware classification

## Large-Scale Feature Coverage

| Feature | Current Implementation |
|---|---|
| Real-time log collection | Live evidence console + endpoint-agent simulator |
| Endpoint agent | Safe simulator that generates browser, login, file, and network events |
| Live alert system | Alert Center creates alert records from suspicious events |
| Automated response | Safe response-action records for isolation, blocking, disabling, and reset actions |
| SIEM integration | SIEM JSON export for events and alerts |
| User behavior analytics | Per-user risk baseline and suspicious behavior scoring |
| Threat intelligence | Offline demo reputation lookup for domains, IPs, and files |
| Central database/case management | SQLite live events, alerts, cases, and response actions |
| Role-based access control | Demo role switcher for admin, investigator, viewer |
| Real-time dashboard | Live feed + endpoint simulation; can be refreshed during monitoring |
| Forensic preservation | Evidence/report SHA-256 hashes and chain-of-custody manifest |
| Predictive risk scoring | User forecast score plus Isolation Forest anomaly scoring |
- Browser history parser and Windows event log parser
