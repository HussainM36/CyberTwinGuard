import copy
import json
import time
import streamlit as st
import streamlit.components.v1 as components
from pyvis.network import Network

from backend.twin_module.graph_builder import build_nx_graph
from backend.twin_module.twin_service import (
    list_preset_topologies,
    load_preset_topology,
    run_twin_simulation,
)

st.set_page_config(page_title="CyberTwinGuard — Twin Visual Playground", layout="wide")
st.title("🛡️ Digital Twin & Attack Propagation Visual Sandbox")
st.caption("Interactive debugger for Module 04 (Activation), Module 05 (Propagation), and What-If Controls")


def render_pyvis_graph(company_dict: dict, node_states: dict | None = None, height_px: int = 480) -> str:
    """Converts CompanyGraph + optional step snapshot into an interactive, fixed-layout PyVis HTML graph."""
    G = build_nx_graph(company_dict)
    net = Network(height=f"{height_px}px", width="100%", directed=True, bgcolor="#0E1117", font_color="white")
    net.toggle_physics(False)  # Locks deterministic (x, y) tier coordinates from graph_builder.py

    shape_map = {
        "firewall": "diamond",
        "endpoint": "dot",
        "server": "square",
        "database": "database",
    }

    for node_id, data in G.nodes(data=True):
        state = node_states.get(node_id, {}) if node_states else {}
        status = state.get("status", data.get("status", "SAFE"))
        color = state.get("color", data.get("color", "#00CC96"))

        tooltip = (
            f"<b>{data['label']}</b> ({node_id})<br>"
            f"Status: <b>{status}</b><br>"
            f"Type: {data['type'].upper()} | Criticality: {data['criticality']}<br>"
            f"Vuln Score: {data['vulnerability_score']} | Open Ports: {data['open_ports']}<br>"
            f"Patched: {data['is_patched']} | MFA: {data['mfa_enabled']} | EDR: {data['edr_active']}"
        )

        net.add_node(
            node_id,
            label=f"{data['label']}\n[{status}]",
            title=tooltip,
            color=color,
            shape=shape_map.get(data["type"], "dot"),
            size=26 if data["type"] in ("server", "database") else 22,
            x=data["x"],
            y=data["y"],
            fixed=True,
        )

    for src, tgt, edge_data in G.edges(data=True):
        edge_color = "#4A90E2" if edge_data.get("firewall_filtered") else "#888888"
        edge_label = f"{edge_data['protocol']}:{edge_data['port']}"
        if edge_data.get("firewall_filtered"):
            edge_label += " (FW)"
        net.add_edge(src, tgt, label=edge_label, color=edge_color, width=2, arrows="to")

    return net.generate_html()


# ==========================================
# SIDEBAR: TOPOLOGY & ATTACK CONFIGURATION
# ==========================================
with st.sidebar:
    st.header("1. Company Topology Source")
    source_mode = st.radio("Load Topology From:", ["Preset Enterprise JSON", "Paste Custom JSON"])

    if source_mode == "Preset Enterprise JSON":
        presets = list_preset_topologies()
        selected_preset = st.selectbox("Select Enterprise:", presets)
        base_company = load_preset_topology(selected_preset).model_dump()
    else:
        default_sample = json.dumps(load_preset_topology("fincorp_enterprise").model_dump(), indent=2)
        custom_json_str = st.text_area("Paste CompanyGraph JSON:", value=default_sample, height=220)
        try:
            base_company = json.loads(custom_json_str)
        except Exception as e:
            st.error(f"Invalid JSON: {e}")
            st.stop()

    st.divider()
    st.header("2. Simulated Threat Trigger")
    node_ids = [n["id"] for n in base_company["nodes"]]
    entry_node = st.selectbox("Breach Entry Node:", node_ids, index=min(1, len(node_ids) - 1))
    threat_type = st.selectbox(
        "Attack Type:",
        ["Brute Force", "Ransomware Lateral Encryption", "Remote Code Execution", "SQL Injection Exfiltration"],
    )
    mitre_lookup = {
        "Brute Force": ("T1110", "Brute Force"),
        "Ransomware Lateral Encryption": ("T1486", "Data Encrypted for Impact"),
        "Remote Code Execution": ("T1190", "Exploit Public-Facing Application"),
        "SQL Injection Exfiltration": ("T1041", "Exfiltration Over C2 Channel"),
    }
    mitre_id, mitre_name = mitre_lookup[threat_type]
    confidence = st.slider("ML Detection Confidence:", min_value=0.30, max_value=1.00, value=0.95, step=0.01)
    start_time = st.text_input("Attack Start Time (HH:MM):", value="09:00")


# ==========================================
# INTERACTIVE NODE HARDENING (WHAT-IF TWEAKS)
# ==========================================
st.subheader("⚙️ Dynamic Node Security Controls (Live What-If Toggles)")
st.markdown("Modify any device's security posture below and watch the attack path recalculate immediately:")

modified_company = copy.deepcopy(base_company)
cols = st.columns(min(4, max(1, len(modified_company["nodes"]))))

isolated_nodes = set()
for idx, node in enumerate(modified_company["nodes"]):
    with cols[idx % len(cols)]:
        with st.container(border=True):
            st.markdown(f"**{node['label']}**")
            st.caption(f"ID: `{node['id']}` | Ports: `{node['open_ports']}`")
            node["is_patched"] = st.checkbox("Patched", value=node["is_patched"], key=f"patch_{node['id']}")
            node["mfa_enabled"] = st.checkbox("MFA Enabled", value=node["mfa_enabled"], key=f"mfa_{node['id']}")
            node["edr_active"] = st.checkbox("EDR Active", value=node["edr_active"], key=f"edr_{node['id']}")
            node["vulnerability_score"] = st.slider(
                "Vuln Score", 0.10, 1.00, float(node["vulnerability_score"]), 0.05, key=f"vuln_{node['id']}"
            )
            if st.checkbox("Isolate Node (Cut Edges)", value=False, key=f"iso_{node['id']}"):
                isolated_nodes.add(node["id"])

if isolated_nodes:
    modified_company["edges"] = [
        e for e in modified_company["edges"] if e["source"] not in isolated_nodes and e["target"] not in isolated_nodes
    ]

# ==========================================
# RUN SIMULATION ENGINE
# ==========================================
alert_payload = {
    "alert_id": "ALT-PLAYGROUND",
    "timestamp": start_time,
    "threat_type": threat_type,
    "mitre_id": mitre_id,
    "mitre_name": mitre_name,
    "confidence": confidence,
    "severity": "CRITICAL" if confidence >= 0.85 else "HIGH",
    "entry_node_id": entry_node,
}

sim_result = run_twin_simulation(modified_company, alert_payload, start_time=start_time)
steps = sim_result["timeline_steps"]

# ==========================================
# KPI SUMMARY METRICS
# ==========================================
st.divider()
k1, k2, k3, k4 = st.columns(4)
k1.metric("Threat Score", f"{sim_result['threat_score']} / 100")
k2.metric("Compromised Nodes (Red)", len(sim_result["compromised_nodes"]))
k3.metric("At-Risk Nodes (Orange)", len(sim_result["at_risk_nodes"]))
k4.metric("Total Propagation Hops", len(steps))

# ==========================================
# VISUAL GRAPH + TIMELINE SCRUBBER / ANIMATION
# ==========================================
left_col, right_col = st.columns([2, 1])

with right_col:
    st.subheader("🎬 Attack Replay & Animation")
    play_anim = st.button("▶ Play Live Step-by-Step Animation", use_container_width=True)

    selected_step_num = st.slider(
        "Scrub Timeline Step:",
        min_value=1,
        max_value=len(steps),
        value=len(steps),
    )

    st.markdown("### Chronological Event Log")
    for s in steps:
        badge = "🔴" if s["status"] == "COMPROMISED" else ("🟠" if s["status"] == "AT_RISK" else "🟢")
        st.markdown(
            f"**Step {s['step']} [{s['time']}]** {badge} `{s['node_label']}`  \n"
            f"*{s['action']}* (`{s['mitre_technique']}` | Prob: `{s['spread_probability']}`)"
        )

with left_col:
    st.subheader(f"🌐 Digital Twin Topology — {modified_company['company_name']}")
    graph_placeholder = st.empty()

    if play_anim:
        for s in steps:
            html_code = render_pyvis_graph(modified_company, node_states=s["graph_snapshot"])
            with graph_placeholder.container():
                st.info(f"Playing Step {s['step']}/{len(steps)} [{s['time']}]: {s['action']}")
                components.html(html_code, height=500)
            time.sleep(1.3)
    else:
        current_step = steps[selected_step_num - 1]
        html_code = render_pyvis_graph(modified_company, node_states=current_step["graph_snapshot"])
        with graph_placeholder.container():
            st.caption(f"Showing State at Step {current_step['step']} ({current_step['time']}): {current_step['action']}")
            components.html(html_code, height=500)

with st.expander("🔍 Inspect Raw Output JSON (Sent to Member 3 & Member 4)"):
    st.json(sim_result)