import networkx as nx

from shared.schemas import ThreatAlert, TimelineStep
from shared.utils import slugify_id
from backend.twin_module.config import STATUS_COMPROMISED, COLOR_MAP


def take_graph_snapshot(G: nx.DiGraph) -> dict[str, dict[str, str]]:
    return {
        node_id: {
            "status": data["status"],
            "color": data["color"],
        }
        for node_id, data in G.nodes(data=True)
    }


def activate_digital_twin(
    G: nx.DiGraph, alert: ThreatAlert, start_time: str = "09:00"
) -> tuple[str, TimelineStep]:
    if G.number_of_nodes() == 0:
        raise ValueError("Cannot activate Digital Twin: company topology contains 0 nodes.")

    candidate_id = slugify_id(alert.entry_node_id)

    if candidate_id in G.nodes:
        entry_id = candidate_id
    else:
        endpoints = [
            (nid, d.get("vulnerability_score", 0.5))
            for nid, d in G.nodes(data=True)
            if d.get("type") == "endpoint"
        ]
        if endpoints:
            entry_id = max(endpoints, key=lambda item: item[1])[0]
        else:
            all_nodes = [
                (nid, d.get("vulnerability_score", 0.5))
                for nid, d in G.nodes(data=True)
            ]
            entry_id = max(all_nodes, key=lambda item: item[1])[0]

    G.nodes[entry_id]["status"] = STATUS_COMPROMISED
    G.nodes[entry_id]["color"] = COLOR_MAP[STATUS_COMPROMISED]

    node_label = G.nodes[entry_id]["label"]
    step_1 = TimelineStep(
        step=1,
        time=f"{start_time} AM",
        node_id=entry_id,
        node_label=node_label,
        status=STATUS_COMPROMISED,
        color=COLOR_MAP[STATUS_COMPROMISED],
        action=f"Initial Compromise — {alert.threat_type} on {node_label}",
        mitre_technique=f"{alert.mitre_id} — {alert.mitre_name}",
        spread_probability=alert.confidence,
        graph_snapshot=take_graph_snapshot(G),
    )

    return entry_id, step_1