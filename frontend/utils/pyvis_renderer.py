"""Render one replay frame as a self-contained PyVis/vis-network HTML page.

No streamlit import: the page embeds the returned HTML with st.iframe.
Layout is a deterministic layered (left-to-right) layout: one column per network tier,
physics off, so nodes never move between frames; only colours, tooltips and edge
highlights change.
"""

import html
from collections import deque
from typing import Any

from pyvis.network import Network

from backend.twin_module.config import COLOR_MAP, STATUS_SAFE

COLUMN_GAP_PX = 200  # >= 180 px between tiers
ROW_GAP_PX = 120  # >= 110 px between nodes in a tier
TIER_LABEL_OFFSET_PX = 85  # tier captions sit this far above the top row
TIER_NAMES = {1: "Edge", 2: "Access", 3: "Internal", 4: "Core"}
LABEL_WRAP_CHARS = 14
STATE_LABELS = {
    "SAFE": "Safe",
    "AT_RISK": "At risk",
    "COMPROMISED": "Compromised",
    "BLOCKED": "Blocked",
}
NODE_SIZE = 14
NODE_SIZE_HIGH = 18  # HIGH / CRITICAL assets
EDGE_IDLE = "#B0B7C3"
EDGE_SMOOTH = {"enabled": True, "type": "curvedCW", "roundness": 0.15}


def _company_dict(company: Any) -> dict:
    return company.model_dump() if hasattr(company, "model_dump") else company


def assign_tiers(company: Any) -> dict[str, int]:
    """Column index (1 = outermost) for every node.

    Uses the topology's own ``tier`` attribute when every node has an integer one.
    Otherwise falls back to BFS distance from the entry points (firewall-type nodes,
    else nodes with no incoming edges); unreachable nodes go in one extra last column.
    """
    data = _company_dict(company)
    nodes = data["nodes"]
    if nodes and all(isinstance(n.get("tier"), int) for n in nodes):
        return {n["id"]: n["tier"] for n in nodes}

    successors: dict[str, list[str]] = {n["id"]: [] for n in nodes}
    has_incoming: set[str] = set()
    for e in data["edges"]:
        if e["source"] in successors and e["target"] in successors:
            successors[e["source"]].append(e["target"])
            has_incoming.add(e["target"])

    roots = [n["id"] for n in nodes if str(n.get("type", "")).lower() == "firewall"]
    roots = roots or [n["id"] for n in nodes if n["id"] not in has_incoming] or [nodes[0]["id"]]
    tiers = {r: 1 for r in roots}
    queue = deque(roots)
    while queue:
        current = queue.popleft()
        for nxt in successors[current]:
            if nxt not in tiers:
                tiers[nxt] = tiers[current] + 1
                queue.append(nxt)
    last = max(tiers.values()) + 1
    return {n["id"]: tiers.get(n["id"], last) for n in nodes}


def compute_layout(company: Any) -> dict[str, tuple[float, float]]:
    """Deterministic pixel positions: x by tier, y evenly spaced within the tier.

    Within a column, nodes are ordered by the average row of their predecessors
    (one barycentre pass) to reduce edge crossings; ties keep topology-file order.
    """
    data = _company_dict(company)
    tiers = assign_tiers(data)
    file_order = {n["id"]: i for i, n in enumerate(data["nodes"])}
    predecessors: dict[str, list[str]] = {nid: [] for nid in tiers}
    for e in data["edges"]:
        if e["source"] in tiers and e["target"] in tiers:
            predecessors[e["target"]].append(e["source"])

    columns = sorted(set(tiers.values()))
    row_of: dict[str, float] = {}
    positions: dict[str, tuple[float, float]] = {}
    for col_idx, tier in enumerate(columns):
        members = [nid for nid in tiers if tiers[nid] == tier]

        def sort_key(nid: str) -> tuple[float, int]:
            placed = [row_of[p] for p in predecessors[nid] if p in row_of]
            return (sum(placed) / len(placed) if placed else float(file_order[nid]), file_order[nid])

        members.sort(key=sort_key)
        offset = (len(members) - 1) / 2
        for row, nid in enumerate(members):
            row_of[nid] = row - offset
            positions[nid] = (float(col_idx * COLUMN_GAP_PX), float((row - offset) * ROW_GAP_PX))
    return positions


def wrap_label(label: str, width: int = LABEL_WRAP_CHARS) -> str:
    """Split a long label onto two lines at the word break nearest the middle."""
    if len(label) <= width or " " not in label:
        return label
    middle = len(label) / 2
    spaces = [i for i, ch in enumerate(label) if ch == " "]
    cut = min(spaces, key=lambda i: abs(i - middle))
    return label[:cut] + "\n" + label[cut + 1 :]


def tier_caption(tier: int) -> str:
    return f"Tier {tier} · {TIER_NAMES[tier]}" if tier in TIER_NAMES else f"Tier {tier}"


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

    # Faint tier captions above each column (fixed, non-interactive text nodes).
    tiers = assign_tiers(data)
    top_y = min(y for _, y in positions.values()) - TIER_LABEL_OFFSET_PX
    column_x: dict[int, float] = {}
    for nid, tier in tiers.items():
        column_x.setdefault(tier, positions[nid][0])
    for tier, x in sorted(column_x.items()):
        net.add_node(
            f"__tier_{tier}",
            label=tier_caption(tier),
            shape="text",
            font={"size": 13, "color": "#9CA3AF"},
            x=x,
            y=top_y,
            physics=False,
            fixed=True,
            chosen=False,
        )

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
        high = str(node.get("criticality", "")).upper() in ("HIGH", "CRITICAL")
        net.add_node(
            nid,
            label=wrap_label(node["label"]),  # dot shape draws the label below the node
            title=tooltip,
            color={"background": state["color"], "border": "#1F2937" if is_current else state["color"]},
            borderWidth=4 if is_current else 1,
            size=NODE_SIZE_HIGH if high else NODE_SIZE,
            shape="dot",
            font={"size": 12, "color": "#1F2937"},
            x=x,
            y=y,
            physics=False,
            fixed=True,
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
            smooth=EDGE_SMOOTH,
            arrows={"to": {"enabled": True, "scaleFactor": 0.6}},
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
