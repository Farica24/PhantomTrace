from __future__ import annotations

import io
import pathlib

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from flask import Flask, Response, redirect, render_template, request, send_file, session, url_for

from phantomtrace.agent_simulator import generate_agent_event
from phantomtrace.anomaly import add_ml_anomaly_scores
from phantomtrace.behavior import analyze_user_behavior, predictive_risk
from phantomtrace.correlation import build_evidence_graph, correlate_events
from phantomtrace.database import (
    clear_live_events,
    fetch_alerts,
    fetch_cases,
    fetch_live_events,
    fetch_response_actions,
    insert_live_event,
    insert_response_action,
    sync_alerts,
    update_alert_status,
    update_case_status,
    upsert_case,
)
from phantomtrace.detection import detect_suspicious_events
from phantomtrace.enrichment import (
    build_case_summary,
    build_recommendations,
    calculate_confidence,
    extract_iocs,
    map_mitre_techniques,
)
from phantomtrace.forensics import preserve_evidence
from phantomtrace.preprocessing import load_sample_events, load_uploaded_csvs, preprocess_events
from phantomtrace.reconstruction import reconstruct_timeline, summarize_incident
from phantomtrace.reporting import build_markdown_report
from phantomtrace.response import build_response_playbook, generate_alerts
from phantomtrace.scoring import calculate_threat_score, threat_type_summary
from phantomtrace.siem import export_siem_bundle
from phantomtrace.threat_intel import reputation_lookup


ROOT = pathlib.Path(__file__).parent
SAMPLE_LOGS = ROOT / "data" / "sample_evidence_logs.csv"
DATABASE = ROOT / "phantomtrace_live_events.db"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
app.secret_key = "phantomtrace-demo-secret"

LAST_REPORT = "# PhantomTrace Investigation Report\n\nRun an investigation first."
LAST_EVENTS = pd.DataFrame()
LAST_ALERTS = pd.DataFrame()


def risk_color(level: str) -> str:
    return {"HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#22c55e"}.get(level, "#64748b")


def analyze_request():
    realtime_imported = ingest_realtime_csv(DATABASE, REALTIME_CSV)
    uploaded_files = request.files.getlist("logs")
    has_uploads = any(file.filename for file in uploaded_files)
    live_events = fetch_live_events(DATABASE)
    has_live_events = not live_events.empty
    use_sample = request.form.get("use_sample", "on") == "on" or (not has_uploads and not has_live_events)

    case_context = {
        "case_id": request.form.get("case_id", "PT-CASE-001"),
        "investigator": request.form.get("investigator", "College Cybersecurity Cell"),
        "asset": request.form.get("asset", "Lab System"),
        "department": request.form.get("department", "Computer Science Department"),
    }

    if use_sample:
        preprocess_result = load_sample_events(str(SAMPLE_LOGS))
    else:
        preprocess_result = load_uploaded_csvs(uploaded_files)

    if has_live_events:
        live_result = preprocess_events(live_events)
        combined = pd.concat([preprocess_result.events, live_result.events], ignore_index=True)
        preprocess_result = preprocess_events(combined, preprocess_result.warnings + live_result.warnings)

    events = add_ml_anomaly_scores(detect_suspicious_events(preprocess_result.events))
    timeline = reconstruct_timeline(events)
    score = calculate_threat_score(events)
    summary = threat_type_summary(events)
    correlated = correlate_events(events, window_minutes=20)
    graph = build_evidence_graph(events)
    incident_summary = summarize_incident(timeline)
    iocs = extract_iocs(events)
    intel_rows = reputation_lookup(iocs)
    mitre_rows = map_mitre_techniques(events)
    recommendations = build_recommendations(events)
    behavior_rows = analyze_user_behavior(events)
    forecast_rows = predictive_risk(events)
    confidence = calculate_confidence(events)
    case_summary = build_case_summary(case_context, score, confidence)
    upsert_case(DATABASE, case_summary)
    sync_alerts(DATABASE, generate_alerts(events, str(case_summary["asset"])))
    alerts = fetch_alerts(DATABASE)
    cases = fetch_cases(DATABASE)
    response_actions = fetch_response_actions(DATABASE)
    playbook = build_response_playbook(score, alerts)
    report = build_markdown_report(
        events,
        timeline,
        summary,
        score,
        incident_summary,
        case_summary,
        iocs,
        mitre_rows,
        recommendations,
    )

    return {
        "events": events,
        "timeline": timeline,
        "score": score,
        "summary": summary,
        "correlated": correlated,
        "graph": graph,
        "incident_summary": incident_summary,
        "report": report,
        "warnings": preprocess_result.warnings,
        "use_sample": use_sample,
        "case_summary": case_summary,
        "iocs": iocs,
        "intel_rows": intel_rows,
        "mitre_rows": mitre_rows,
        "recommendations": recommendations,
        "behavior_rows": behavior_rows,
        "forecast_rows": forecast_rows,
        "confidence": confidence,
        "live_events": live_events,
        "realtime_imported": realtime_imported,
        "alerts": alerts,
        "cases": cases,
        "playbook": playbook,
        "response_actions": response_actions,
    }


def build_threat_chart(summary: pd.DataFrame) -> str:
    if summary.empty:
        return ""

    fig = px.bar(
        summary,
        x="Threat Type",
        y="Events",
        color="Risk",
        color_discrete_map={"HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#22c55e"},
    )
    fig.update_layout(
        height=330,
        margin=dict(l=8, r=8, t=14, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#dce6f3"),
        xaxis=dict(gridcolor="rgba(255,255,255,0.08)"),
        yaxis=dict(gridcolor="rgba(255,255,255,0.08)"),
        legend=dict(bgcolor="rgba(0,0,0,0)"),
    )
    return fig.to_html(full_html=False, include_plotlyjs=False, config={"displayModeBar": False})


def build_heatmap(events: pd.DataFrame) -> str:
    suspicious = events[events["is_suspicious"]].copy()
    if suspicious.empty:
        return ""

    suspicious["hour"] = suspicious["timestamp"].dt.hour
    heatmap = suspicious.groupby(["event_type", "hour"]).size().reset_index(name="count")
    fig = px.density_heatmap(
        heatmap,
        x="hour",
        y="event_type",
        z="count",
        color_continuous_scale="Reds",
    )
    fig.update_layout(
        height=330,
        margin=dict(l=8, r=8, t=14, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#dce6f3"),
        xaxis=dict(gridcolor="rgba(255,255,255,0.08)"),
        yaxis=dict(gridcolor="rgba(255,255,255,0.08)"),
    )
    return fig.to_html(full_html=False, include_plotlyjs=False, config={"displayModeBar": False})


def build_graph_chart(graph: nx.DiGraph) -> str:
    if graph.number_of_nodes() == 0:
        return ""

    positions = nx.spring_layout(graph, seed=42)
    edge_x, edge_y = [], []
    for source, target in graph.edges():
        x0, y0 = positions[source]
        x1, y1 = positions[target]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        line=dict(width=1.4, color="rgba(148,163,184,0.75)"),
        hoverinfo="none",
        mode="lines",
    )

    node_x, node_y, labels, colors, sizes = [], [], [], [], []
    for node_id, data in graph.nodes(data=True):
        x, y = positions[node_id]
        node_x.append(x)
        node_y.append(y)
        labels.append(data["label"])
        colors.append(risk_color(data["risk"]))
        sizes.append(22 + min(data["score"], 100) / 4)

    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers+text",
        text=labels,
        textposition="top center",
        hovertext=labels,
        marker=dict(size=sizes, color=colors, line=dict(width=1, color="#111827")),
    )

    fig = go.Figure(data=[edge_trace, node_trace])
    fig.update_layout(
        height=420,
        showlegend=False,
        margin=dict(l=8, r=8, t=14, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#dce6f3"),
        xaxis=dict(showgrid=False, zeroline=False, visible=False),
        yaxis=dict(showgrid=False, zeroline=False, visible=False),
    )
    return fig.to_html(full_html=False, include_plotlyjs=False, config={"displayModeBar": False})


@app.route("/", methods=["GET", "POST"])
def dashboard():
    global LAST_ALERTS, LAST_EVENTS, LAST_REPORT
    analysis = analyze_request()
    LAST_REPORT = analysis["report"]
    LAST_EVENTS = analysis["events"]
    LAST_ALERTS = analysis["alerts"]

    events = analysis["events"]
    suspicious_events = events[events["is_suspicious"]]

    context = {
        **analysis,
        "events_table": events.to_dict("records"),
        "timeline_rows": analysis["timeline"].to_dict("records"),
        "summary_rows": analysis["summary"].to_dict("records"),
        "correlation_rows": analysis["correlated"].to_dict("records"),
        "logs_processed": len(events),
        "suspicious_count": int(events["is_suspicious"].sum()),
        "high_count": int((suspicious_events["risk_level"] == "HIGH").sum()) if not suspicious_events.empty else 0,
        "medium_count": int((suspicious_events["risk_level"] == "MEDIUM").sum()) if not suspicious_events.empty else 0,
        "live_event_rows": analysis["live_events"].sort_values("created_at", ascending=False).to_dict("records")
        if not analysis["live_events"].empty
        else [],
        "alert_rows": analysis["alerts"].to_dict("records") if not analysis["alerts"].empty else [],
        "case_rows": analysis["cases"].to_dict("records") if not analysis["cases"].empty else [],
        "playbook_rows": analysis["playbook"],
        "response_action_rows": analysis["response_actions"].to_dict("records")
        if not analysis["response_actions"].empty
        else [],
        "intel_rows": analysis["intel_rows"],
        "behavior_rows": analysis["behavior_rows"],
        "forecast_rows": analysis["forecast_rows"],
        "current_user": session.get("user", "guest"),
        "current_role": session.get("role", "viewer"),
        "realtime_csv": str(REALTIME_CSV),
        "realtime_imported": analysis["realtime_imported"],
        "threat_chart": build_threat_chart(analysis["summary"]),
        "heatmap": build_heatmap(events),
        "graph_chart": build_graph_chart(analysis["graph"]),
    }
    return render_template("dashboard.html", **context)


@app.route("/login", methods=["POST"])
def login():
    session["user"] = request.form.get("username") or "college_admin"
    session["role"] = request.form.get("role") or "admin"
    return redirect(url_for("dashboard"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("dashboard"))


@app.route("/live-event", methods=["POST"])
def add_live_event():
    timestamp = request.form.get("manual_timestamp") or pd.Timestamp.now().strftime("%Y-%m-%d %H:%M:%S")
    event = {
        "timestamp": timestamp.replace("T", " "),
        "source": request.form.get("manual_source") or "live_console",
        "user": request.form.get("manual_user") or "student01",
        "event_type": request.form.get("manual_event_type") or "browser",
        "action": request.form.get("manual_action") or "observed",
        "target": request.form.get("manual_target") or "unknown",
        "details": request.form.get("manual_details") or "Manual evidence entry",
        "ip_address": request.form.get("manual_ip") or "0.0.0.0",
    }
    insert_live_event(DATABASE, event)
    return redirect(url_for("dashboard"))


@app.route("/clear-live-events", methods=["POST"])
def clear_live_feed():
    clear_live_events(DATABASE)
    return redirect(url_for("dashboard"))


@app.route("/simulate-agent", methods=["POST"])
def simulate_agent():
    insert_live_event(DATABASE, generate_agent_event(request.form.get("asset", "CS-LAB-PC-12")))
    return redirect(url_for("dashboard"))


@app.route("/alert-status", methods=["POST"])
def set_alert_status():
    update_alert_status(
        DATABASE,
        request.form.get("alert_key", ""),
        request.form.get("status", "OPEN"),
    )
    return redirect(url_for("dashboard"))


@app.route("/case-status", methods=["POST"])
def set_case_status():
    update_case_status(
        DATABASE,
        request.form.get("case_id", "PT-CASE-001"),
        request.form.get("status", "OPEN"),
    )
    return redirect(url_for("dashboard"))


@app.route("/response-action", methods=["POST"])
def response_action():
    if session.get("role", "viewer") == "viewer":
        return redirect(url_for("dashboard"))
    insert_response_action(
        DATABASE,
        request.form.get("action_type", "isolate_asset"),
        request.form.get("target", "unknown"),
        session.get("user", "Security Lead"),
    )
    return redirect(url_for("dashboard"))


@app.route("/siem-export")
def siem_export():
    result = export_siem_bundle(ROOT / "siem_exports", LAST_EVENTS, LAST_ALERTS)
    return Response(
        f"SIEM export created:\n{result['path']}\nEvents: {result['event_count']}\nAlerts: {result['alert_count']}",
        mimetype="text/plain",
    )


@app.route("/preserve-evidence", methods=["POST"])
def preserve_case_evidence():
    case_id = request.form.get("case_id", "PT-CASE-001")
    result = preserve_evidence(ROOT / "preserved_evidence", case_id, LAST_EVENTS, LAST_REPORT)
    return Response(
        f"Evidence preserved:\n{result['path']}\nEvidence hash: {result['evidence_hash']}\nReport hash: {result['report_hash']}",
        mimetype="text/plain",
    )


@app.route("/download-report")
def download_report():
    buffer = io.BytesIO(LAST_REPORT.encode("utf-8"))
    return send_file(
        buffer,
        as_attachment=True,
        download_name="phantomtrace_investigation_report.md",
        mimetype="text/markdown",
    )


@app.route("/health")
def health():
    return Response("OK", mimetype="text/plain")


if __name__ == "__main__":
    app.run(debug=False, use_reloader=False)

