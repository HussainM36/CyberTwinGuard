"""Render one replay frame as a self-contained PyVis/vis-network HTML page.

No streamlit import: the page embeds the returned HTML with st.iframe.
Layout is fixed (spring_layout, seed=42) and physics is off, so nodes don't move
between frames; only colours, tooltips and edge highlights change.
"""

import html
from typing import Any

import networkx as nx
from pyvis.network import Network

from backend.twin_module.config import COLOR_MAP, STATUS_SAFE

LAYOUT_SEED = 42
LAYOUT_SCALE = 320  # spring_layout returns [-1, 1]; vis-network wants pixels
STATE_LABELS = {
    "SAFE": "Safe",
    "AT_RISK": "At risk",
    "COMPROMISED": "Compromised",
    "BLOCKED": "Blocked",
}
CRITICALITY_SIZE = {"LOW": 18, "MEDIUM": 22, "HIGH": 27, "CRITICAL": 32}
EDGE_IDLE = "#B0B7C3"


def _company_dict(company: Any) -> dict:
    return company.model_dump() if hasattr(company, "model_dump") else company


def compute_layout(company: Any) -> dict[str, tuple[float, float]]:
    """Deterministic pixel positions for every node in the topology."""
    data = _company_dict(company)
    G = nx.DiGraph()
    G.add_nodes_from(n["id"] for n in data["nodes"])
    G.add_edges_from((e["source"], e["target"]) for e in data["edges"])
    pos = nx.spring_layout(G, seed=LAYOUT_SEED)
    return {nid: (float(x) * LAYOUT_SCALE, float(y) * LAYOUT_SCALE) for nid, (x, y) in pos.items()}


def legend_items() -> list[tuple[str, str]]:
    """(label, hex colour) for the four node states, colours from config.COLOR_MAP."""
    return [(STATE_LABELS[s], COLOR_MAP[s]) for s in ("SAFE", "AT_RISK", "COMPROMISED", "BLOCKED")]


def render_frame(
    company: Any,
    frame: dict,
    positions: dict[str, tuple[float, float]] | None = None,
    height_px: int = 560,
) -> str:
    """Return a full HTML document showing the network as it is in ``frame``."""
    data = _company_dict(company)
    positions = positions or compute_layout(data)
    states = frame["node_states"]
    node_hops = frame.get("node_hops", {})

    net = Network(height=f"{height_px}px", width="100%", directed=True, cdn_resources="in_line")
    net.toggle_physics(False)

    for node in data["nodes"]:
        nid = node["id"]
        state = states.get(nid, {"status": STATUS_SAFE, "color": COLOR_MAP[STATUS_SAFE]})
        status = state["status"]
        hop = node_hops.get(nid)
        tooltip = "\n".join(
            [
                node["label"],
                f"State: {STATE_LABELS.get(status, status)}",
                f"Hop: {hop if hop is not None else '-'}",
                f"Type: {node['type']}  |  Criticality: {node['criticality']}",
            ]
        )
        is_current = nid == frame["node_id"]
        x, y = positions[nid]
        net.add_node(
            nid,
            label=node["label"],
            title=tooltip,
            color={"background": state["color"], "border": "#1F2937" if is_current else state["color"]},
            borderWidth=4 if is_current else 1,
            size=CRITICALITY_SIZE.get(node["criticality"].upper(), 22),
            shape="dot",
            x=x,
            y=y,
            physics=False,
        )

    for edge in data["edges"]:
        src, dst = edge["source"], edge["target"]
        is_current = src == frame.get("source_node_id") and dst == frame["node_id"]
        on_path = (
            states.get(src, {}).get("status") == "COMPROMISED"
            and states.get(dst, {}).get("status") in ("COMPROMISED", "AT_RISK", "BLOCKED")
        )
        if is_current:
            colour, width = frame["event_color"], 4
        elif on_path:
            colour, width = states[dst]["color"], 2
        else:
            colour, width = EDGE_IDLE, 1
        net.add_edge(
            src,
            dst,
            title=f"{edge['protocol']}:{edge['port']}" + (" (firewall filtered)" if edge.get("firewall_filtered") else ""),
            color=colour,
            width=width,
            dashes=bool(edge.get("firewall_filtered")),
        )

    doc = net.generate_html()
    return doc.replace("</body>", _legend_html() + "</body>", 1)


def _legend_html() -> str:
    swatches = "".join(
        f'<span style="display:inline-flex;align-items:center;margin-right:14px">'
        f'<span style="width:12px;height:12px;border-radius:50%;background:{colour};'
        f'display:inline-block;margin-right:6px;border:1px solid #555"></span>{html.escape(label)}</span>'
        for label, colour in legend_items()
    )
    return (
        '<div style="position:absolute;top:8px;left:8px;padding:6px 10px;background:rgba(255,255,255,.9);'
        'border:1px solid #ddd;border-radius:6px;font:13px sans-serif;color:#111">'
        f"{swatches}</div>"
    )
