import base64
import copy
import json
import time
import streamlit as st
import streamlit.components.v1 as components

from backend.twin_module.graph_builder import build_nx_graph
from backend.twin_module.twin_service import (
    list_preset_topologies,
    load_preset_topology,
    run_twin_simulation,
)
from backend.twin_module.topology_discovery import build_topology_from_traffic_flows
from backend.twin_module.stream_adapter import parse_traffic_csv, classify_flow_row
from backend.twin_module.lan_scanner import scan_live_lab_topology

st.set_page_config(page_title="CyberTwinGuard — Twin Visual Playground", layout="wide")
st.title("🛡️ Digital Twin & Attack Propagation Visual Sandbox")
st.caption("Interactive debugger for Module 04 (Activation), Module 05 (Propagation), Live Discovery & Physical LAN Twin")


def _build_svg_icon(device_type: str, stroke_color: str) -> str:
    """Generates an offline Base64 SVG icon for real-world network hardware."""
    icons = {
        "firewall": f"""
            <svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
                <circle cx="32" cy="32" r="30" fill="#161B22" stroke="{stroke_color}" stroke-width="3"/>
                <path d="M32 14 L46 20 V31 C46 41 39.5 48.5 32 51 C24.5 48.5 18 41 18 31 V20 Z"
                      fill="{stroke_color}" fill-opacity="0.22" stroke="{stroke_color}" stroke-width="2.5"/>
                <path d="M26 32 L30 36 L39 27" fill="none" stroke="{stroke_color}" stroke-width="2.5" stroke-linecap="round"/>
            </svg>""",
        "endpoint": f"""
            <svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
                <circle cx="32" cy="32" r="30" fill="#161B22" stroke="{stroke_color}" stroke-width="3"/>
                <rect x="17" y="18" width="30" height="20" rx="3" fill="{stroke_color}" fill-opacity="0.22" stroke="{stroke_color}" stroke-width="2.5"/>
                <line x1="25" y1="45" x2="39" y2="45" stroke="{stroke_color}" stroke-width="2.5" stroke-linecap="round"/>
                <line x1="32" y1="38" x2="32" y2="45" stroke="{stroke_color}" stroke-width="2.5"/>
            </svg>""",
        "server": f"""
            <svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
                <circle cx="32" cy="32" r="30" fill="#161B22" stroke="{stroke_color}" stroke-width="3"/>
                <rect x="18" y="17" width="28" height="12" rx="2" fill="{stroke_color}" fill-opacity="0.22" stroke="{stroke_color}" stroke-width="2.5"/>
                <rect x="18" y="34" width="28" height="12" rx="2" fill="{stroke_color}" fill-opacity="0.22" stroke="{stroke_color}" stroke-width="2.5"/>
                <circle cx="23" cy="23" r="1.8" fill="{stroke_color}"/>
                <circle cx="23" cy="40" r="1.8" fill="{stroke_color}"/>
                <line x1="30" y1="23" x2="41" y2="23" stroke="{stroke_color}" stroke-width="2"/>
                <line x1="30" y1="40" x2="41" y2="40" stroke="{stroke_color}" stroke-width="2"/>
            </svg>""",
        "database": f"""
            <svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
                <circle cx="32" cy="32" r="30" fill="#161B22" stroke="{stroke_color}" stroke-width="3"/>
                <ellipse cx="32" cy="20" rx="13" ry="5" fill="{stroke_color}" fill-opacity="0.28" stroke="{stroke_color}" stroke-width="2.5"/>
                <path d="M19 20 V42 C19 45 24.8 47 32 47 C39.2 47 45 45 45 42 V20"
                      fill="{stroke_color}" fill-opacity="0.16" stroke="{stroke_color}" stroke-width="2.5"/>
                <path d="M19 31 C19 34 24.8 36 32 36 C39.2 36 45 34 45 31"
                      fill="none" stroke="{stroke_color}" stroke-width="2.2"/>
            </svg>""",
    }
    svg_raw = icons.get(device_type, icons["server"]).strip()
    b64 = base64.b64encode(svg_raw.encode("utf-8")).decode("utf-8")
    return f"data:image/svg+xml;base64,{b64}"


def render_animated_twin_canvas(
    company_dict: dict,
    timeline_steps: list[dict] | None = None,
    auto_play: bool = True,
    height_px: int = 580,
) -> str:
    """
    Renders a single persistent vis-network canvas with 60 FPS node-to-node packet animation,
    glowing trails, radar shockwaves, and zero iframe flicker.
    """
    G = build_nx_graph(company_dict)

    icon_bank = {}
    for dtype in ("firewall", "endpoint", "server", "database"):
        icon_bank[dtype] = {
            "SAFE": _build_svg_icon(dtype, "#00CC96"),
            "AT_RISK": _build_svg_icon(dtype, "#FFA500"),
            "COMPROMISED": _build_svg_icon(dtype, "#FF4B4B"),
            "BLOCKED": _build_svg_icon(dtype, "#3498DB"),
        }

    nodes_payload = []
    for node_id, data in G.nodes(data=True):
        dtype = data.get("type", "server")
        tooltip = (
            f"<b>{data['label']}</b> ({node_id})<br>"
            f"Type: {dtype.upper()} | Criticality: {data['criticality']}<br>"
            f"Vuln Score: {data['vulnerability_score']} | Open Ports: {data['open_ports']}<br>"
            f"Patched: {data['is_patched']} | MFA: {data['mfa_enabled']} | EDR: {data['edr_active']}"
        )
        nodes_payload.append(
            {
                "id": node_id,
                "baseLabel": data["label"],
                "deviceType": dtype,
                "label": f"{data['label']}\n[SAFE]",
                "title": tooltip,
                "shape": "image",
                "image": icon_bank[dtype]["SAFE"],
                "size": 30,
                "x": data["x"] * 1.25,
                "y": data["y"] * 1.40,
                "fixed": True,
            }
        )

    edges_payload = []
    for idx, (src, tgt, edge_data) in enumerate(G.edges(data=True)):
        base_color = "#388BFD" if edge_data.get("firewall_filtered") else "#6E7681"
        edge_label = f"{edge_data['protocol']}:{edge_data['port']}"
        if edge_data.get("firewall_filtered"):
            edge_label += " (FW)"
        edges_payload.append(
            {
                "id": f"edge_{idx}",
                "from": src,
                "to": tgt,
                "label": edge_label,
                "baseColor": base_color,
                "color": {"color": base_color, "highlight": "#FFFFFF"},
                "width": 2,
                "dashes": False,
            }
        )

    steps_json = json.dumps(timeline_steps or [])
    nodes_json = json.dumps(nodes_payload)
    edges_json = json.dumps(edges_payload)
    icons_json = json.dumps(icon_bank)
    autoplay_js = "true" if auto_play else "false"

    return f"""
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8" />
      <script src="https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"></script>
      <style>
        * {{ box-sizing: border-box; font-family: 'Segoe UI', system-ui, sans-serif; }}
        body {{ margin: 0; background: #0E1117; color: #E6EDF3; overflow: hidden; }}
        #hud-top {{
          display: flex; align-items: center; justify-content: space-between;
          padding: 10px 14px; background: #161B22; border-bottom: 1px solid #30363D;
          gap: 10px; flex-wrap: wrap;
        }}
        .btn-group {{ display: flex; gap: 6px; align-items: center; }}
        button {{
          background: #21262D; color: #E6EDF3; border: 1px solid #30363D;
          padding: 6px 12px; border-radius: 6px; cursor: pointer; font-size: 12px; font-weight: 600;
        }}
        button:hover {{ background: #30363D; border-color: #8B949E; }}
        button.primary {{ background: #1F6FEB; border-color: #388BFD; color: #FFF; }}
        button.primary:hover {{ background: #388BFD; }}
        select {{
          background: #21262D; color: #E6EDF3; border: 1px solid #30363D;
          padding: 5px 8px; border-radius: 6px; font-size: 12px;
        }}
        #status-banner {{
          flex: 1; min-width: 240px; padding: 6px 12px; border-radius: 6px;
          background: #0D1117; border-left: 4px solid #00CC96; font-size: 12.5px;
        }}
        #mynetwork {{ width: 100%; height: {height_px - 95}px; background: #0E1117; }}
        #hud-bottom {{
          display: flex; align-items: center; gap: 12px; padding: 8px 14px;
          background: #161B22; border-top: 1px solid #30363D; font-size: 12px;
        }}
        #step-slider {{ flex: 1; accent-color: #FF4B4B; cursor: pointer; }}
        .legend {{ display: flex; gap: 12px; font-size: 11px; color: #8B949E; }}
        .dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 4px; }}
      </style>
    </head>
    <body>
      <div id="hud-top">
        <div class="btn-group">
          <button id="btn-play" class="primary" onclick="togglePlay()">⏸ Pause</button>
          <button onclick="replayAnimation()">🔄 Replay</button>
          <button onclick="stepNext()">⏭ Next Hop</button>
          <select id="speed-select" onchange="updateSpeed()">
            <option value="0.009">0.5x Slow</option>
            <option value="0.016" selected>1.0x Normal</option>
            <option value="0.032">2.0x Fast</option>
          </select>
        </div>
        <div id="status-banner">Initializing Digital Twin Topology...</div>
      </div>

      <div id="mynetwork"></div>

      <div id="hud-bottom">
        <span id="step-counter">Step 0 / 0</span>
        <input type="range" id="step-slider" min="0" max="0" value="0" oninput="scrubToStep(this.value)" />
        <div class="legend">
          <span><i class="dot" style="background:#00CC96"></i>SAFE</span>
          <span><i class="dot" style="background:#FFA500"></i>AT_RISK</span>
          <span><i class="dot" style="background:#FF4B4B"></i>COMPROMISED</span>
          <span><i class="dot" style="background:#3498DB"></i>BLOCKED</span>
        </div>
      </div>

      <script>
        const RAW_NODES = {nodes_json};
        const RAW_EDGES = {edges_json};
        const STEPS = {steps_json};
        const ICON_BANK = {icons_json};

        const nodesDS = new vis.DataSet(RAW_NODES);
        const edgesDS = new vis.DataSet(RAW_EDGES);

        const container = document.getElementById("mynetwork");
        const network = new vis.Network(
          container,
          {{ nodes: nodesDS, edges: edgesDS }},
          {{
            physics: {{ enabled: false }},
            interaction: {{ hover: true, zoomView: true, dragView: true }},
            edges: {{
              smooth: {{ enabled: true, type: "curvedCW", roundness: 0.14 }},
              font: {{ size: 11, color: "#C9D1D9", background: "#0E1117", strokeWidth: 0 }},
              arrows: {{ to: {{ enabled: true, scaleFactor: 0.85 }} }}
            }},
            nodes: {{
              font: {{ size: 13, face: "Segoe UI, sans-serif", color: "#FFFFFF" }}
            }}
          }}
        );

        let isPlaying = {autoplay_js} && STEPS.length > 0;
        let currentStepIdx = 0;
        let hopProgress = 0.0;
        let speed = 0.016;
        let pulsePhase = 0;

        const slider = document.getElementById("step-slider");
        const counterEl = document.getElementById("step-counter");
        const bannerEl = document.getElementById("status-banner");
        const playBtn = document.getElementById("btn-play");

        if (STEPS.length > 0) {{
          slider.max = STEPS.length - 1;
          counterEl.innerText = `Step 1 / ${{STEPS.length}}`;
        }} else {{
          bannerEl.innerText = "Live Topology Sync Active — Monitoring Network Flows...";
          playBtn.style.display = "none";
          slider.style.display = "none";
        }}

        function findSourceForStep(stepObj) {{
          if (stepObj.source_node_id) return stepObj.source_node_id;
          const matchingEdge = RAW_EDGES.find(e => e.to === stepObj.node_id);
          return matchingEdge ? matchingEdge.from : null;
        }}

        function resetGraphState() {{
          RAW_NODES.forEach(n => {{
            nodesDS.update({{
              id: n.id,
              label: `${{n.baseLabel}}\\n[SAFE]`,
              image: ICON_BANK[n.deviceType]["SAFE"]
            }});
          }});
          RAW_EDGES.forEach(e => {{
            edgesDS.update({{
              id: e.id,
              color: {{ color: e.baseColor, highlight: "#FFFFFF" }},
              width: 2,
              dashes: false
            }});
          }});
        }}

        function applyCompletedStepsUpTo(maxIdx) {{
          resetGraphState();
          for (let i = 0; i <= maxIdx && i < STEPS.length; i++) {{
            const s = STEPS[i];
            const nodeMeta = RAW_NODES.find(n => n.id === s.node_id);
            if (nodeMeta) {{
              nodesDS.update({{
                id: s.node_id,
                label: `${{nodeMeta.baseLabel}}\\n[${{s.status}}]`,
                image: ICON_BANK[nodeMeta.deviceType][s.status] || ICON_BANK[nodeMeta.deviceType]["SAFE"]
              }});
            }}
            const srcId = findSourceForStep(s);
            if (srcId) {{
              const edgeObj = RAW_EDGES.find(e => e.from === srcId && e.to === s.node_id);
              if (edgeObj) {{
                const edgeColor = s.status === "COMPROMISED" ? "#FF4B4B" : (s.status === "AT_RISK" ? "#FFA500" : "#3498DB");
                edgesDS.update({{
                  id: edgeObj.id,
                  color: {{ color: edgeColor, highlight: "#FFFFFF" }},
                  width: s.status === "BLOCKED" ? 2 : 3.5,
                  dashes: s.status === "BLOCKED"
                }});
              }}
            }}
          }}
          if (STEPS[maxIdx]) {{
            updateBanner(STEPS[maxIdx], false);
          }}
        }}

        function updateBanner(stepObj, inTransit) {{
          const borderCol = stepObj.color || "#00CC96";
          bannerEl.style.borderLeftColor = borderCol;
          if (inTransit) {{
            bannerEl.innerHTML = `⚡ <b>[${{stepObj.time}}] Propagating:</b> ${{stepObj.action}} <i>(Prob: ${{stepObj.spread_probability}})</i>`;
          }} else {{
            bannerEl.innerHTML = `<b>Step ${{stepObj.step}}/${{STEPS.length}} [${{stepObj.time}}]:</b> ${{stepObj.action}} &nbsp;|&nbsp; <code>${{stepObj.mitre_technique}}</code>`;
          }}
          counterEl.innerText = `Step ${{stepObj.step}} / ${{STEPS.length}}`;
          slider.value = currentStepIdx;
        }}

        function togglePlay() {{
          if (STEPS.length === 0) return;
          if (!isPlaying && currentStepIdx >= STEPS.length - 1 && hopProgress >= 1.0) {{
            replayAnimation();
            return;
          }}
          isPlaying = !isPlaying;
          playBtn.innerText = isPlaying ? "⏸ Pause" : "▶ Play";
        }}

        function replayAnimation() {{
          if (STEPS.length === 0) return;
          resetGraphState();
          currentStepIdx = 0;
          hopProgress = 0.0;
          isPlaying = true;
          playBtn.innerText = "⏸ Pause";
        }}

        function stepNext() {{
          if (STEPS.length === 0) return;
          isPlaying = false;
          playBtn.innerText = "▶ Play";
          if (hopProgress < 1.0) {{
            hopProgress = 1.0;
            applyCompletedStepsUpTo(currentStepIdx);
          }} else if (currentStepIdx < STEPS.length - 1) {{
            currentStepIdx++;
            hopProgress = 1.0;
            applyCompletedStepsUpTo(currentStepIdx);
          }}
        }}

        function scrubToStep(val) {{
          isPlaying = false;
          playBtn.innerText = "▶ Play";
          currentStepIdx = parseInt(val, 10);
          hopProgress = 1.0;
          applyCompletedStepsUpTo(currentStepIdx);
          network.redraw();
        }}

        function updateSpeed() {{
          speed = parseFloat(document.getElementById("speed-select").value);
        }}

        network.on("afterDrawing", function(ctx) {{
          pulsePhase = (pulsePhase + 0.06) % (Math.PI * 2);

          const allNodes = nodesDS.get();
          allNodes.forEach(n => {{
            if (n.label && n.label.includes("[COMPROMISED]")) {{
              const pos = network.getPositions([n.id])[n.id];
              if (pos) {{
                const radius = 32 + Math.sin(pulsePhase) * 8;
                ctx.save();
                ctx.beginPath();
                ctx.arc(pos.x, pos.y, radius, 0, Math.PI * 2);
                ctx.strokeStyle = "rgba(255, 75, 75, 0.55)";
                ctx.lineWidth = 2.5;
                ctx.stroke();
                ctx.restore();
              }}
            }}
          }});

          if (STEPS.length > 0 && currentStepIdx < STEPS.length) {{
            const stepObj = STEPS[currentStepIdx];
            const srcId = findSourceForStep(stepObj);
            const tgtId = stepObj.node_id;

            if (srcId && tgtId && hopProgress < 1.0) {{
              const positions = network.getPositions([srcId, tgtId]);
              const p0 = positions[srcId];
              const p1 = positions[tgtId];

              if (p0 && p1) {{
                const dx = p1.x - p0.x;
                const dy = p1.y - p0.y;
                const cx = (p0.x + p1.x) / 2 - dy * 0.14;
                const cy = (p0.y + p1.y) / 2 + dx * 0.14;

                const t = hopProgress;
                const invT = 1 - t;
                const px = invT * invT * p0.x + 2 * invT * t * cx + t * t * p1.x;
                const py = invT * invT * p0.y + 2 * invT * t * cy + t * t * p1.y;

                const packetColor = stepObj.color || "#FF4B4B";

                ctx.save();
                ctx.beginPath();
                ctx.moveTo(p0.x, p0.y);
                for (let s = 0; s <= t; s += 0.04) {{
                  const is = 1 - s;
                  const tx = is * is * p0.x + 2 * is * s * cx + s * s * p1.x;
                  const ty = is * is * p0.y + 2 * is * s * cy + s * s * p1.y;
                  ctx.lineTo(tx, ty);
                }}
                ctx.strokeStyle = packetColor;
                ctx.lineWidth = 4;
                ctx.shadowColor = packetColor;
                ctx.shadowBlur = 12;
                ctx.stroke();

                ctx.beginPath();
                ctx.arc(px, py, 7, 0, Math.PI * 2);
                ctx.fillStyle = "#FFFFFF";
                ctx.shadowColor = packetColor;
                ctx.shadowBlur = 18;
                ctx.fill();

                ctx.beginPath();
                ctx.arc(px, py, 11, 0, Math.PI * 2);
                ctx.strokeStyle = packetColor;
                ctx.lineWidth = 2.5;
                ctx.stroke();
                ctx.restore();
              }}
            }}
          }}
        }});

        function animationLoop() {{
          if (isPlaying && STEPS.length > 0) {{
            const stepObj = STEPS[currentStepIdx];
            const srcId = findSourceForStep(stepObj);

            if (currentStepIdx === 0 && !srcId) {{
              applyCompletedStepsUpTo(0);
              hopProgress += speed * 1.4;
              if (hopProgress >= 1.0) {{
                if (STEPS.length > 1) {{
                  currentStepIdx = 1;
                  hopProgress = 0.0;
                }} else {{
                  isPlaying = false;
                  playBtn.innerText = "🔄 Replay";
                }}
              }}
            }} else {{
              updateBanner(stepObj, hopProgress < 1.0);
              hopProgress += speed;

              if (hopProgress >= 1.0) {{
                hopProgress = 1.0;
                applyCompletedStepsUpTo(currentStepIdx);

                if (currentStepIdx < STEPS.length - 1) {{
                  currentStepIdx++;
                  hopProgress = 0.0;
                }} else {{
                  isPlaying = false;
                  playBtn.innerText = "🔄 Replay";
                }}
              }}
            }}
          }}
          network.redraw();
          requestAnimationFrame(animationLoop);
        }}

        if (STEPS.length > 0 && !isPlaying) {{
          currentStepIdx = STEPS.length - 1;
          hopProgress = 1.0;
          applyCompletedStepsUpTo(currentStepIdx);
        }}
        network.once("afterDrawing", () => network.fit({{ animation: false }}));
        requestAnimationFrame(animationLoop);
      </script>
    </body>
    </html>
    """


def render_simulation_dashboard(company_data: dict, sim_result: dict, key_prefix: str = "main"):
    steps = sim_result["timeline_steps"]

    st.divider()
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Threat Score", f"{sim_result['threat_score']} / 100")
    k2.metric("Compromised Nodes (Red)", len(sim_result["compromised_nodes"]))
    k3.metric("At-Risk Nodes (Orange)", len(sim_result["at_risk_nodes"]))
    k4.metric("Total Timeline Events", len(steps))

    if sim_result.get("attack_paths"):
        st.warning(f"**Detected Lateral Attack Chains:** {'  |  '.join(sim_result['attack_paths'])}")

    left_col, right_col = st.columns([2.2, 1])

    with left_col:
        st.subheader(f"🌐 Live Digital Twin Propagation — {company_data['company_name']}")
        html_code = render_animated_twin_canvas(
            company_data,
            timeline_steps=steps,
            auto_play=True,
            height_px=580,
        )
        components.html(html_code, height=595)

    with right_col:
        st.subheader("📋 Chronological Attack Log")
        st.caption("Use the HUD controls on the canvas to Pause, Replay, Step Hop-by-Hop, or adjust Speed.")
        with st.container(height=540):
            for s in steps:
                if s["status"] == "COMPROMISED":
                    badge = "🔴"
                elif s["status"] == "AT_RISK":
                    badge = "🟠"
                elif s["status"] == "BLOCKED":
                    badge = "🔵"
                else:
                    badge = "🟢"
                st.markdown(
                    f"**Step {s['step']} [{s['time']}]** {badge} `{s['node_label']}`  \n"
                    f"*{s['action']}* (`{s['mitre_technique']}` | Prob: `{s['spread_probability']}`)"
                )

    with st.expander("🔍 Inspect Raw Output JSON (Sent to Ananya & Prinson)"):
        st.json(sim_result)


# ==========================================
# SIDEBAR: MODE SELECTION
# ==========================================
with st.sidebar:
    st.header("1. Digital Twin Mode")
    source_mode = st.radio(
        "Select Source:",
        [
            "Preset Enterprise JSON",
            "Paste Custom JSON",
            "🔴 Live Traffic Stream (Auto-Discovery)",
            "🖥️ Live Physical LAN Scan (Real PCs)",
        ],
    )

# ==========================================
# MODE 3: LIVE TRAFFIC STREAM AUTO-DISCOVERY
# ==========================================
if source_mode == "🔴 Live Traffic Stream (Auto-Discovery)":
    st.subheader("📡 Real-Time Network Flow Discovery & Automatic Twin Activation")
    st.markdown(
        "Ingests live network packets (`src_ip`, `dst_ip`, `dst_port`, `protocol`), reconstructs the enterprise "
        "Digital Twin topology on the fly, and automatically launches animated lookahead propagation the moment a threat hits."
    )

    uploaded_csv = st.sidebar.file_uploader("Upload Network Flow CSV (CIC-IDS2017 / Live Logs):", type=["csv"])
    if uploaded_csv:
        csv_content = uploaded_csv.getvalue().decode("utf-8", errors="ignore")
    else:
        with open("shared/mock_data/live_enterprise_stream.csv", "r", encoding="utf-8") as f:
            csv_content = f.read()

    flows = parse_traffic_csv(csv_content)
    st.sidebar.success(f"Loaded {len(flows)} network flow packets.")

    if st.button("▶ Start Real-Time Network Discovery & Threat Monitor", use_container_width=True):
        stream_box = st.empty()
        observed_flows = []
        discovered_company = None
        triggered_alert = None

        for flow in flows:
            observed_flows.append(flow)
            discovered_company = build_topology_from_traffic_flows(
                observed_flows,
                company_id="comp_live_stream",
                company_name="Live Auto-Discovered Enterprise",
            )
            alert_hit = classify_flow_row(flow)

            with stream_box.container():
                if alert_hit is None:
                    st.info(
                        f"🟢 Packet #{flow['row_num']} [BENIGN]: `{flow['src_ip']}` → `{flow['dst_ip']}:{flow['dst_port']}` "
                        f"({flow['protocol']}) | Discovered **{len(discovered_company['nodes'])} Nodes** & "
                        f"**{len(discovered_company['edges'])} Edges**"
                    )
                    components.html(
                        render_animated_twin_canvas(discovered_company, timeline_steps=[], auto_play=False, height_px=460),
                        height=475,
                    )
                else:
                    st.error(
                        f"🚨 Packet #{flow['row_num']} [THREAT DETECTED]: **{alert_hit['threat_type']} ({alert_hit['mitre_id']})** "
                        f"targeting `{flow['dst_ip']}`! Activating Digital Twin Lookahead..."
                    )
                    triggered_alert = alert_hit
                    break
            time.sleep(0.7)

        if discovered_company and triggered_alert:
            st.session_state["live_company"] = discovered_company
            st.session_state["live_sim"] = run_twin_simulation(discovered_company, triggered_alert, start_time="09:00")
        elif discovered_company:
            st.success("Stream completed with 0 malicious packets detected. All discovered nodes remain SAFE.")

    if "live_sim" in st.session_state and "live_company" in st.session_state:
        render_simulation_dashboard(st.session_state["live_company"], st.session_state["live_sim"], key_prefix="live")

# ==========================================
# MODE 4: LIVE PHYSICAL LAN SCAN (REAL PCs)
# ==========================================
elif source_mode == "🖥️ Live Physical LAN Scan (Real PCs)":
    st.subheader("🖥️ Real-World Physical LAN Digital Twin")
    st.markdown("Probes active IPv4 hosts and open TCP ports on your physical network to construct a live Digital Twin.")

    custom_cidr = st.sidebar.text_input("Optional Subnet CIDR (leave blank for auto-detect):", value="")
    if st.button("🔍 Scan Physical Network & Build Live Twin", use_container_width=True):
        with st.spinner("Scanning local subnet for active PCs and open ports..."):
            lab_company = scan_live_lab_topology(
                subnet_cidr=custom_cidr.strip() or None,
                company_name="Live Physical Lab Enterprise",
            )
            st.session_state["lab_company"] = lab_company
            st.success(f"Discovered {len(lab_company['nodes'])} physical network nodes!")

    if "lab_company" in st.session_state:
        lab_comp = st.session_state["lab_company"]
        node_ids = [n["id"] for n in lab_comp["nodes"]]
        attacker_node = st.sidebar.selectbox(
            "Select Compromised Physical PC (Entry Node):",
            node_ids,
            index=len(node_ids) - 1,
        )
        lab_alert = {
            "alert_id": "ALT-REAL-LAN",
            "timestamp": "09:00",
            "threat_type": "Lateral SMB/SQL Brute Force",
            "mitre_id": "T1110",
            "mitre_name": "Brute Force",
            "confidence": 0.96,
            "severity": "CRITICAL",
            "entry_node_id": attacker_node,
        }
        lab_sim = run_twin_simulation(lab_comp, lab_alert, start_time="09:00")
        render_simulation_dashboard(lab_comp, lab_sim, key_prefix="phys_lab")

# ==========================================
# MODES 1 & 2: PRESET OR CUSTOM TOPOLOGY
# ==========================================
else:
    with st.sidebar:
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
    "Attack Type (Standard & 2026 Real-Time):",
    [
        "[Standard] Brute Force",
        "[Standard] Ransomware Lateral Encryption",
        "[Standard] Remote Code Execution",
        "[Standard] SQL Injection Exfiltration",
        "[2026] AiTM MFA Session Hijack",
        "[2026] Edge / VPN Zero-Day Exploit",
        "[2026] Defense Impairment (LotL / EDR Bypass)",
        "[2026] Shadow API & Cloud Token Hijack",
    ],
)
        mitre_lookup = {
    "[Standard] Brute Force": ("T1110", "Brute Force"),
    "[Standard] Ransomware Lateral Encryption": ("T1486", "Data Encrypted for Impact"),
    "[Standard] Remote Code Execution": ("T1190", "Exploit Public-Facing Application"),
    "[Standard] SQL Injection Exfiltration": ("T1041", "Exfiltration Over C2 Channel"),
    "[2026] AiTM MFA Session Hijack": ("T1557", "Adversary-in-the-Middle"),
    "[2026] Edge / VPN Zero-Day Exploit": ("T1068", "Exploitation for Privilege Escalation"),
    "[2026] Defense Impairment (LotL / EDR Bypass)": ("T1685", "Disable or Modify Tools"),
    "[2026] Shadow API & Cloud Token Hijack": ("T1078.004", "Cloud Accounts"),
}
        mitre_id, mitre_name = mitre_lookup[threat_type]
        confidence = st.slider("ML Detection Confidence:", min_value=0.30, max_value=1.00, value=0.95, step=0.01)
        start_time = st.text_input("Attack Start Time (HH:MM):", value="09:00")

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
    render_simulation_dashboard(modified_company, sim_result, key_prefix="static")