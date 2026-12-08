from collections import deque
from datetime import datetime, timedelta
from typing import Union
import uuid

from shared.schemas import CompanyGraph, ThreatAlert, SimulationResult, TimelineStep
from backend.twin_module.config import (
    STATUS_SAFE,
    STATUS_AT_RISK,
    STATUS_COMPROMISED,
    COLOR_MAP,
    COMPROMISE_THRESHOLD,
    AT_RISK_THRESHOLD,
    DEFAULT_HOP_DELAY_MINS,
)
from backend.twin_module.graph_builder import build_nx_graph
from backend.twin_module.activator import activate_digital_twin, take_graph_snapshot
from backend.twin_module.attack_rules import (
    compute_spread_probability,
    get_hop_mitre_details,
)


def _format_sim_time(base_dt: datetime, offset_mins: int) -> str:
    return (base_dt + timedelta(minutes=offset_mins)).strftime("%I:%M %p")


def simulate_propagation(
    company_input: Union[CompanyGraph, dict],
    alert_input: Union[ThreatAlert, dict],
    start_time: str = "09:00",
) -> SimulationResult:
    alert = (
        alert_input
        if isinstance(alert_input, ThreatAlert)
        else ThreatAlert(**alert_input)
    )
    G = build_nx_graph(company_input)

    entry_id, first_step = activate_digital_twin(G, alert, start_time=start_time)

    base_dt = datetime.strptime(start_time, "%H:%M")
    elapsed_mins = 0
    step_counter = 1
    timeline: list[TimelineStep] = [first_step]

    queue = deque([entry_id])
    visited = {entry_id}

    while queue:
        current_node = queue.popleft()

        for _, neighbor, edge_data in G.out_edges(current_node, data=True):
            if neighbor in visited:
                continue

            target_data = G.nodes[neighbor]
            prob = compute_spread_probability(target_data, edge_data, alert)
            mitre_tech, action_desc = get_hop_mitre_details(
                target_data, edge_data.get("protocol", "TCP")
            )

            if prob >= COMPROMISE_THRESHOLD:
                visited.add(neighbor)
                queue.append(neighbor)
                elapsed_mins += DEFAULT_HOP_DELAY_MINS
                step_counter += 1

                G.nodes[neighbor]["status"] = STATUS_COMPROMISED
                G.nodes[neighbor]["color"] = COLOR_MAP[STATUS_COMPROMISED]

                timeline.append(
                    TimelineStep(
                        step=step_counter,
                        time=_format_sim_time(base_dt, elapsed_mins),
                        node_id=neighbor,
                        node_label=target_data["label"],
                        status=STATUS_COMPROMISED,
                        color=COLOR_MAP[STATUS_COMPROMISED],
                        action=action_desc,
                        mitre_technique=mitre_tech,
                        spread_probability=prob,
                        graph_snapshot=take_graph_snapshot(G),
                    )
                )

            elif prob >= AT_RISK_THRESHOLD:
                visited.add(neighbor)
                elapsed_mins += 2
                step_counter += 1

                G.nodes[neighbor]["status"] = STATUS_AT_RISK
                G.nodes[neighbor]["color"] = COLOR_MAP[STATUS_AT_RISK]

                timeline.append(
                    TimelineStep(
                        step=step_counter,
                        time=_format_sim_time(base_dt, elapsed_mins),
                        node_id=neighbor,
                        node_label=target_data["label"],
                        status=STATUS_AT_RISK,
                        color=COLOR_MAP[STATUS_AT_RISK],
                        action=f"Exposure Warning — Probe Detected on {target_data['label']}",
                        mitre_technique=mitre_tech,
                        spread_probability=prob,
                        graph_snapshot=take_graph_snapshot(G),
                    )
                )

    compromised_nodes = [
        nid for nid, d in G.nodes(data=True) if d["status"] == STATUS_COMPROMISED
    ]
    at_risk_nodes = [
        nid for nid, d in G.nodes(data=True) if d["status"] == STATUS_AT_RISK
    ]

    node_risk_map = {}
    for nid, d in G.nodes(data=True):
        if d["status"] == STATUS_COMPROMISED:
            node_risk_map[nid] = "CRITICAL"
        elif d["status"] == STATUS_AT_RISK:
            node_risk_map[nid] = "HIGH"
        else:
            node_risk_map[nid] = "SAFE"

    total_nodes = max(len(G.nodes), 1)
    spread_ratio = (len(compromised_nodes) + 0.5 * len(at_risk_nodes)) / total_nodes
    threat_score = min(100, int(round((alert.confidence * 50) + (spread_ratio * 50))))

    return SimulationResult(
        sim_id=f"SIM-{uuid.uuid4().hex[:6].upper()}",
        company_id=G.graph["company_id"],
        alert=alert,
        total_affected=len(compromised_nodes) + len(at_risk_nodes),
        threat_score=threat_score,
        compromised_nodes=compromised_nodes,
        at_risk_nodes=at_risk_nodes,
        node_risk_map=node_risk_map,
        timeline_steps=timeline,
    )