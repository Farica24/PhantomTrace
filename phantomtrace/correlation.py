from __future__ import annotations

import networkx as nx
import pandas as pd


def build_evidence_graph(events: pd.DataFrame) -> nx.DiGraph:
    graph = nx.DiGraph()
    suspicious = events[events["is_suspicious"]].sort_values("timestamp")

    for _, event in suspicious.iterrows():
        label = f"{event['event_id']} | {event['threat_type']}"
        graph.add_node(
            event["event_id"],
            label=label,
            risk=event["risk_level"],
            score=int(event["risk_score"]),
            timestamp=event["timestamp"],
        )

    previous_id = None
    for _, event in suspicious.iterrows():
        current_id = event["event_id"]
        if previous_id:
            graph.add_edge(previous_id, current_id, relationship="chronological")
        previous_id = current_id

    for user, group in suspicious.groupby("user"):
        ids = list(group["event_id"])
        for left, right in zip(ids, ids[1:]):
            if graph.has_edge(left, right):
                graph[left][right]["relationship"] = f"same user: {user}"
            else:
                graph.add_edge(left, right, relationship=f"same user: {user}")

    return graph


def correlate_events(events: pd.DataFrame, window_minutes: int = 20) -> pd.DataFrame:
    suspicious = events[events["is_suspicious"]].sort_values("timestamp").copy()
    if suspicious.empty:
        return suspicious.assign(correlation_group=[])

    groups: list[int] = []
    current_group = 1
    previous_time = None

    for _, event in suspicious.iterrows():
        if previous_time is not None:
            gap = event["timestamp"] - previous_time
            if gap > pd.Timedelta(minutes=window_minutes):
                current_group += 1
        groups.append(current_group)
        previous_time = event["timestamp"]

    suspicious["correlation_group"] = groups
    return suspicious
