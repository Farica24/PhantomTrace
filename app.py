from __future__ import annotations

import pathlib

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from phantomtrace.anomaly import add_ml_anomaly_scores
from phantomtrace.correlation import build_evidence_graph, correlate_events
from phantomtrace.detection import detect_suspicious_events
from phantomtrace.preprocessing import load_sample_events, load_uploaded_csvs
from phantomtrace.reconstruction import reconstruct_timeline, summarize_incident
from phantomtrace.reporting import build_markdown_report
from phantomtrace.scoring import calculate_threat_score, threat_type_summary


ROOT = pathlib.Path(__file__).parent
SAMPLE_LOGS = ROOT / "data" / "sample_evidence_logs.csv"


st.set_page_config(page_title="PhantomTrace", page_icon="PT", layout="wide")


def risk_color(level: str) -> str:
    return {"HIGH": "#d7263d", "MEDIUM": "#f59e0b", "LOW": "#10b981"}.get(level, "#64748b")


def render_metric_card(label: str, value: str, help_text: str | None = None) -> None:
    st.metric(label, value, help=help_text)


def render_evidence_graph(graph: nx.DiGraph) -> None:
    if graph.number_of_nodes() == 0:
        st.info("No suspicious evidence graph could be built yet.")
        return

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
        line=dict(width=1.5, color="#94a3b8"),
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
        sizes.append(20 + min(data["score"], 100) / 4)

    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers+text",
        text=labels,
        textposition="top center",
        hovertext=labels,
        marker=dict(size=sizes, color=colors, line=dict(width=1, color="#0f172a")),
    )

    fig = go.Figure(data=[edge_trace, node_trace])
    fig.update_layout(
        height=420,
        showlegend=False,
        margin=dict(l=10, r=10, t=20, b=10),
        xaxis=dict(showgrid=False, zeroline=False, visible=False),
        yaxis=dict(showgrid=False, zeroline=False, visible=False),
    )
    st.plotly_chart(fig, use_container_width=True)


def render_attack_flow(timeline: pd.DataFrame) -> None:
    if timeline.empty:
        st.info("No reconstructed attack sequence is available.")
        return

    for index, row in timeline.reset_index(drop=True).iterrows():
        st.markdown(f"**{row['time']}** -> {row['incident_step']}  \n`{row['evidence']}`")
        if index < len(timeline) - 1:
            st.markdown("<div style='font-size: 22px; color: #64748b;'>↓</div>", unsafe_allow_html=True)


st.title("PhantomTrace")
st.caption("AI-Based Cybersecurity & Digital Forensics Timeline Reconstruction System")

with st.sidebar:
    st.header("Evidence Upload")
    uploaded_files = st.file_uploader(
        "Upload CSV logs",
        type=["csv"],
        accept_multiple_files=True,
        help="Upload browser, login, file, or network logs using the expected CSV format.",
    )

    # Auto-disable sample data as soon as the user uploads files
    has_uploads = bool(uploaded_files)
    use_sample = st.toggle(
        "Use sample evidence",
        value=not has_uploads,
        help="Turn this off to analyse your own uploaded CSV files.",
    )

    if has_uploads and use_sample:
        st.info("💡 You have uploaded files. Toggle **Use sample evidence** off to analyse them.")

    st.divider()
    st.subheader("Detection Settings")
    correlation_window = st.slider("Correlation window", 5, 60, 20, help="Minutes between suspicious events to group together.")

if has_uploads and not use_sample:
    preprocess_result = load_uploaded_csvs(uploaded_files)
else:
    if not use_sample and not has_uploads:
        st.warning("No files uploaded. Falling back to sample evidence.")
    preprocess_result = load_sample_events(str(SAMPLE_LOGS))

events = add_ml_anomaly_scores(detect_suspicious_events(preprocess_result.events))
correlated = correlate_events(events, window_minutes=correlation_window)
timeline = reconstruct_timeline(events)
score = calculate_threat_score(events)
summary = threat_type_summary(events)
incident_summary = summarize_incident(timeline)
graph = build_evidence_graph(events)

for warning in preprocess_result.warnings:
    st.warning(warning)

top_left, top_mid, top_right, top_last = st.columns(4)
with top_left:
    render_metric_card("Logs Processed", str(len(events)))
with top_mid:
    render_metric_card("Suspicious Events", str(int(events["is_suspicious"].sum())))
with top_right:
    render_metric_card("Threat Score", f"{score['score']}%")
with top_last:
    render_metric_card("Risk Level", score["level"])

st.success(incident_summary)

tab_dashboard, tab_timeline, tab_evidence, tab_report = st.tabs(
    ["Dashboard", "Attack Timeline", "Evidence Table", "Report"]
)

with tab_dashboard:
    left, right = st.columns([1, 1])

    with left:
        st.subheader("Threat Analysis")
        if summary.empty:
            st.info("No suspicious threat categories detected.")
        else:
            fig = px.bar(
                summary,
                x="Threat Type",
                y="Events",
                color="Risk",
                color_discrete_map={"HIGH": "#d7263d", "MEDIUM": "#f59e0b", "LOW": "#10b981"},
            )
            fig.update_layout(height=360, margin=dict(l=10, r=10, t=20, b=10))
            st.plotly_chart(fig, use_container_width=True)

    with right:
        st.subheader("Suspicious Event Heatmap")
        heatmap_events = events[events["is_suspicious"]].copy()
        if heatmap_events.empty:
            st.info("No suspicious events to show in the heatmap.")
        else:
            heatmap_events["hour"] = heatmap_events["timestamp"].dt.hour
            heatmap = heatmap_events.groupby(["event_type", "hour"]).size().reset_index(name="count")
            fig = px.density_heatmap(
                heatmap,
                x="hour",
                y="event_type",
                z="count",
                color_continuous_scale="Reds",
            )
            fig.update_layout(height=360, margin=dict(l=10, r=10, t=20, b=10))
            st.plotly_chart(fig, use_container_width=True)

    st.subheader("Evidence Correlation Graph")
    render_evidence_graph(graph)

with tab_timeline:
    left, right = st.columns([0.9, 1.1])
    with left:
        st.subheader("Reconstructed Cyber Incident")
        render_attack_flow(timeline)
    with right:
        st.subheader("Timeline Details")
        st.dataframe(timeline, use_container_width=True, hide_index=True)
        if not correlated.empty:
            st.subheader("Correlation Groups")
            st.dataframe(
                correlated[
                    [
                        "event_id",
                        "timestamp",
                        "user",
                        "threat_type",
                        "risk_level",
                        "correlation_group",
                        "detection_reason",
                    ]
                ],
                use_container_width=True,
                hide_index=True,
            )

with tab_evidence:
    st.subheader("Processed Evidence")
    st.dataframe(
        events[
            [
                "event_id",
                "timestamp",
                "source",
                "user",
                "event_type",
                "action",
                "target",
                "ip_address",
                "threat_type",
                "risk_level",
                "risk_score",
                "ml_anomaly",
                "detection_reason",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )

with tab_report:
    st.subheader("Final Investigation Report")
    report = build_markdown_report(events, timeline, summary, score, incident_summary)
    st.download_button(
        "Download Report",
        data=report,
        file_name="phantomtrace_investigation_report.md",
        mime="text/markdown",
    )
    st.markdown(report)
