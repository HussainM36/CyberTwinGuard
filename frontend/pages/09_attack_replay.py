"""Module 11 - Attack Replay ("Cyber CCTV").

Step through a twin simulation frame by frame: fixed-layout PyVis graph, step slider,
Play/Pause, and a side panel with the current event and a cumulative event log.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:  # allow `streamlit run frontend/pages/09_attack_replay.py`
    sys.path.insert(0, str(ROOT))

import pandas as pd
import streamlit as st

from backend.twin_module.twin_service import (
    list_preset_topologies,
    load_preset_topology,
    run_twin_simulation,
)
from frontend.utils.pyvis_renderer import STATE_LABELS, compute_layout, render_frame
from frontend.utils.replay_frames import build_frames
from frontend.utils.replay_setup import default_entry_node, with_entry_node

MOCK_DIR = ROOT / "shared" / "mock_data"
PLAY_INTERVAL_S = 1.0
GRAPH_HEIGHT_PX = 560
STATE_BADGES = {  # text + icon + colour, so state is never shown by colour alone
    "SAFE": ("green", ":material/check_circle:"),
    "AT_RISK": ("orange", ":material/warning:"),
    "COMPROMISED": ("red", ":material/dangerous:"),
    "BLOCKED": ("blue", ":material/shield:"),
}

st.set_page_config(page_title="Attack replay", page_icon=":material/replay:", layout="wide")

st.session_state.setdefault("replay", None)
st.session_state.setdefault("playing", False)
st.session_state.setdefault("pending_idx", None)
st.session_state.setdefault("timer_changed", False)


def load_alerts() -> dict[str, dict]:
    """sample_alert.json first, then every non-empty mock_*.json that parses as an alert."""
    alerts: dict[str, dict] = {}
    paths = sorted(MOCK_DIR.glob("*.json"), key=lambda p: (p.name != "sample_alert.json", p.name))
    for path in paths:
        if path.name != "sample_alert.json" and not path.name.startswith("mock_"):
            continue
        if path.stat().st_size == 0:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and "alert_id" in data:
            alerts[path.name] = data
    return alerts


def toggle_playback(last_idx: int) -> None:
    """Play/Pause. Runs before the fragment body, so no queued step is applied on Pause."""
    playing = not st.session_state.playing
    if playing and st.session_state.get("frame_slider", 1) - 1 >= last_idx:
        st.session_state.frame_slider = 1  # at the end: replay from the start
    st.session_state.playing = playing
    st.session_state.pending_idx = None
    st.session_state.timer_changed = True


def stop_playback() -> None:
    """Slider moved by hand: pause."""
    if st.session_state.playing:
        st.session_state.playing = False
        st.session_state.pending_idx = None
        st.session_state.timer_changed = True


st.title("Attack replay")
st.caption("Replay how an attack spreads through the digital twin, one timeline step at a time.")

companies = list_preset_topologies()
alerts = load_alerts()
if not companies or not alerts:
    st.error("No preset topologies or alert files found.", title="Nothing to replay")
    st.stop()

with st.container(horizontal=True, vertical_alignment="bottom"):
    company_id = st.selectbox(
        "Company",
        companies,
        index=companies.index("fincorp_enterprise") if "fincorp_enterprise" in companies else 0,
        key="company_id",
    )
    alert_file = st.selectbox(
        "Alert",
        list(alerts),
        format_func=lambda f: f"{alerts[f]['threat_type']} ({alerts[f]['mitre_id']}) - {f}",
        key="alert_file",
    )
    company = load_preset_topology(company_id).model_dump()
    alert = alerts[alert_file]
    node_labels = {n["id"]: n["label"] for n in company["nodes"]}
    default_entry, alert_entry_found = default_entry_node(company, alert)
    entry_node = st.selectbox(
        "Entry node",
        list(node_labels),
        index=list(node_labels).index(default_entry),
        format_func=lambda nid: f"{node_labels[nid]} ({nid})",
        key=f"entry_node__{company_id}__{alert_file}",  # per scenario, so the default re-applies
        help=(
            "Defaults to the alert's entry node if it exists in this company, otherwise to the "
            "first access-tier endpoint (or the first non-firewall node in tiers 1-2)."
            + (
                ""
                if alert_entry_found
                else f" This alert's entry node `{alert['entry_node_id']}` isn't in this company."
            )
        ),
    )
    run_clicked = st.button("Run simulation", type="primary", icon=":material/play_circle:")

if run_clicked:
    sim = run_twin_simulation(company_id, with_entry_node(alert, entry_node))
    frames = build_frames(sim)
    st.session_state.replay = {
        "company_id": company_id,
        "alert_file": alert_file,
        "entry_node": entry_node,
        "company": company,
        "sim": sim,
        "frames": frames,
        "positions": compute_layout(company),
    }
    st.session_state.frame_slider = 1
    st.session_state.playing = False
    st.session_state.pending_idx = None

replay = st.session_state.replay
if replay is None:
    st.info("Pick a company and an alert, then run the simulation.")
    st.stop()

sim = replay["sim"]
final = replay["frames"][-1]
st.caption(
    f"Showing **{replay['company_id']}** with **{replay['alert_file']}**, "
    f"entering at **{replay['entry_node']}** ({sim['sim_id']}, {len(replay['frames'])} steps)"
)
with st.grid(4):
    st.metric("Compromised", len(sim["compromised_nodes"]), border=True)
    st.metric("At risk", len(sim["at_risk_nodes"]), border=True)
    st.metric("Blocked", len(final["blocked"]), border=True)
    st.metric("Threat score", f"{sim['threat_score']} / 100", border=True)


@st.fragment(run_every=PLAY_INTERVAL_S if st.session_state.playing else None)
def replay_player() -> None:
    frames = replay["frames"]
    last = len(frames) - 1

    if st.session_state.timer_changed:
        st.session_state.timer_changed = False
        st.rerun()  # full rerun redefines the fragment with/without run_every

    if st.session_state.playing and st.session_state.pending_idx is not None:
        st.session_state.frame_slider = st.session_state.pending_idx + 1
        st.session_state.pending_idx = None

    with st.container(horizontal=True, vertical_alignment="bottom"):
        playing = st.session_state.playing
        st.button(
            "Pause" if playing else "Play",
            icon=":material/pause:" if playing else ":material/play_arrow:",
            key="play_pause",
            on_click=toggle_playback,
            args=(last,),
        )
        if last > 0:
            st.slider("Step", min_value=1, max_value=last + 1, key="frame_slider", on_change=stop_playback)
        else:
            st.session_state.frame_slider = 1
            st.caption("This simulation has a single step.")

    idx = min(max(st.session_state.frame_slider - 1, 0), last)
    frame = frames[idx]

    graph_col, panel_col = st.columns([3, 2])
    with graph_col:
        st.iframe(
            render_frame(replay["company"], frame, replay["positions"], height_px=GRAPH_HEIGHT_PX),
            height=GRAPH_HEIGHT_PX + 30,
            alt=(
                f"Network at step {frame['step']}: {len(frame['compromised'])} compromised, "
                f"{len(frame['at_risk'])} at risk, {len(frame['blocked'])} blocked"
            ),
        )
        st.caption("Hover a node for its name, state and hop. Dashed edges are firewall filtered.")

    with panel_col:
        with st.container(border=True):
            st.markdown(f"**Step {frame['step']} of {len(frames)}** · {frame['time']}")
            colour, icon = STATE_BADGES.get(frame["event_status"], ("gray", None))
            st.badge(STATE_LABELS.get(frame["event_status"], frame["event_status"]), color=colour, icon=icon)
            st.markdown(
                f"**Node:** {frame['node_label']} (`{frame['node_id']}`)  \n"
                f"**Hop:** {frame['hop']}  \n"
                f"**MITRE ID:** {frame['mitre_id']}"
                + (f" — {frame['mitre_name']}" if frame["mitre_name"] else "")
                + f"  \n**Spread probability:** {frame['spread_probability']:.2f}"
            )
            st.caption(frame["action"])

        st.markdown("**Event log**")
        log = pd.DataFrame(
            [
                {
                    "Step": f["step"],
                    "Time": f["time"],
                    "Hop": f["hop"],
                    "Node": f["node_label"],
                    "State": STATE_LABELS.get(f["event_status"], f["event_status"]),
                    "MITRE ID": f["mitre_id"],
                }
                for f in frames[: idx + 1]
            ]
        )
        st.dataframe(
            log,
            hide_index=True,
            height=min(38 + 35 * len(log), 300),
            alt=f"Attack events from step 1 to step {frame['step']}",
        )

    if st.session_state.playing:
        if idx < last:
            st.session_state.pending_idx = idx + 1
        else:
            st.session_state.playing = False
            st.rerun()  # reached the end: stop the timer


replay_player()
