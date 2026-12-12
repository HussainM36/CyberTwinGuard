import json
import random
from pathlib import Path

import pytest

from backend.twin_module.config import COLOR_MAP
from backend.twin_module.twin_service import load_preset_topology, run_twin_simulation
from frontend.utils.pyvis_renderer import compute_layout, render_frame
from frontend.utils.replay_frames import build_frames

MOCK_DIR = Path(__file__).resolve().parent.parent / "shared" / "mock_data"

# mock_bruteforce.json is empty in the repo; sample_alert.json carries the same T1110 alert.
SCENARIOS = ["sample_alert.json", "mock_ransomware.json", "mock_blocked_attack.json"]


def _simulate(alert_file: str) -> dict:
    alert = json.loads((MOCK_DIR / alert_file).read_text(encoding="utf-8"))
    return run_twin_simulation("fincorp_enterprise", alert)


@pytest.fixture(params=SCENARIOS)
def sim_result(request):
    return _simulate(request.param)


def test_frame_count_matches_timeline(sim_result):
    frames = build_frames(sim_result)
    assert len(frames) == len(sim_result["timeline_steps"])
    assert [f["step"] for f in frames] == sorted(s["step"] for s in sim_result["timeline_steps"])


def test_first_frame_only_entry_node_affected(sim_result):
    first = build_frames(sim_result)[0]
    affected = {nid for nid, s in first["node_states"].items() if s["status"] != "SAFE"}
    assert affected == {first["node_id"]}
    assert first["hop"] == 0
    assert first["source_node_id"] is None


def test_blocked_node_stays_blocked_in_later_frames(sim_result):
    frames = build_frames(sim_result)
    for i, frame in enumerate(frames):
        if frame["event_status"] == "BLOCKED":
            for later in frames[i:]:
                assert later["node_states"][frame["node_id"]]["status"] == "BLOCKED"


def test_bruteforce_scenario_has_sticky_blocks():
    """Guard: the scenario above must actually exercise the BLOCKED path."""
    frames = build_frames(_simulate("sample_alert.json"))
    assert frames[-1]["blocked"] == ["backup_vault", "hr_server"]


def test_last_frame_matches_final_result(sim_result):
    last = build_frames(sim_result)[-1]
    assert last["compromised"] == sorted(sim_result["compromised_nodes"])
    assert last["at_risk"] == sorted(sim_result["at_risk_nodes"])


def test_steps_are_sorted_and_hops_follow_source_chain():
    sim = _simulate("sample_alert.json")
    shuffled = dict(sim, timeline_steps=random.Random(0).sample(sim["timeline_steps"], k=len(sim["timeline_steps"])))
    frames = build_frames(shuffled)
    assert frames == build_frames(sim)
    hops = {f["node_id"]: f["hop"] for f in frames}
    expected = {
        "employee_pc_1": 0,
        "hr_server": 1,
        "finance_server": 1,
        "central_database": 2,
        "backup_vault": 3,
    }
    assert hops == expected
    assert frames[-1]["node_hops"] == expected
    assert frames[0]["mitre_id"] == "T1110"
    assert frames[0]["mitre_name"] == "Brute Force"


def test_layout_is_deterministic():
    company = load_preset_topology("fincorp_enterprise")
    assert compute_layout(company) == compute_layout(company.model_dump())


def test_render_frame_fixed_positions_physics_off_and_state_colours():
    company = load_preset_topology("fincorp_enterprise").model_dump()
    frames = build_frames(_simulate("sample_alert.json"))
    positions = compute_layout(company)

    first = render_frame(company, frames[0], positions)
    last = render_frame(company, frames[-1], positions)

    assert '"enabled": false' in first  # vis-network physics off
    for node in company["nodes"]:
        assert f'"id": "{node["id"]}"' in last
        x, y = positions[node["id"]]
        assert f'"x": {x}' in first and f'"x": {x}' in last
    assert COLOR_MAP["COMPROMISED"] in last
    assert COLOR_MAP["BLOCKED"] in last
    assert "Hop: 2" in last  # central_database tooltip
    for colour in COLOR_MAP.values():  # legend shows all four states
        assert colour in first
