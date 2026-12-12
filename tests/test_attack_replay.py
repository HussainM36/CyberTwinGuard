import json
import random
from pathlib import Path

import pytest

from backend.twin_module.config import COLOR_MAP
from backend.twin_module.twin_service import (
    list_preset_topologies,
    load_preset_topology,
    run_twin_simulation,
)
from frontend.utils.pyvis_renderer import (
    COLUMN_GAP_PX,
    ROW_GAP_PX,
    assign_tiers,
    compute_layout,
    render_frame,
    tier_caption,
    wrap_label,
)
from frontend.utils.replay_frames import build_frames
from frontend.utils.replay_setup import default_entry_node, with_entry_node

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


PRESETS = list_preset_topologies()


def test_layout_is_deterministic():
    company = load_preset_topology("fincorp_enterprise")
    assert compute_layout(company) == compute_layout(company.model_dump())


@pytest.mark.parametrize("preset", PRESETS)
def test_layered_layout_columns_follow_tiers_with_min_spacing(preset):
    company = load_preset_topology(preset).model_dump()
    pos = compute_layout(company)
    tiers = assign_tiers(company)

    assert set(pos) == {n["id"] for n in company["nodes"]}
    assert tiers == {n["id"]: n["tier"] for n in company["nodes"]}  # uses the topology's tier
    assert len(set(pos.values())) == len(pos)  # no two nodes share a spot

    # x is shared within a tier and increases with tier, >= 180 px apart
    column_x = {}
    for nid, (x, _) in pos.items():
        assert column_x.setdefault(tiers[nid], x) == x
    xs = [column_x[t] for t in sorted(column_x)]
    assert all(b - a >= 180 for a, b in zip(xs, xs[1:]))

    # rows within a column are >= 110 px apart and centred on y = 0
    for tier in column_x:
        ys = sorted(y for nid, (_, y) in pos.items() if tiers[nid] == tier)
        assert all(b - a >= 110 for a, b in zip(ys, ys[1:]))
        assert abs(sum(ys)) < 1e-9
    assert COLUMN_GAP_PX >= 180 and ROW_GAP_PX >= 110


def test_tier_fallback_uses_bfs_from_entry_point():
    company = load_preset_topology("fincorp_enterprise").model_dump()
    for node in company["nodes"]:
        del node["tier"]
    tiers = assign_tiers(company)
    assert tiers["perimeter_firewall"] == 1
    assert tiers["employee_pc_1"] == tiers["employee_pc_2"] == 2
    assert tiers["finance_server"] == tiers["active_directory"] == 3
    assert tiers["central_database"] == 4
    assert tiers["backup_vault"] == 5
    assert len(set(compute_layout(company).values())) == len(company["nodes"])


def test_wrap_label():
    assert wrap_label("HR & Payroll Server") == "HR & Payroll\nServer"
    assert wrap_label("Core Finance Server") == "Core Finance\nServer"
    assert wrap_label("Backup") == "Backup"
    assert wrap_label("supercalifragilistic") == "supercalifragilistic"  # no space: leave it


@pytest.mark.parametrize("preset", PRESETS)
def test_render_every_preset(preset):
    company = load_preset_topology(preset).model_dump()
    sim = run_twin_simulation(preset, json.loads((MOCK_DIR / "sample_alert.json").read_text(encoding="utf-8")))
    frames = build_frames(sim)
    positions = compute_layout(company)
    pages = [render_frame(company, f, positions) for f in frames]
    for page in pages:
        assert '"enabled": false' in page  # physics off
        assert '"type": "curvedCW"' in page
        assert json.dumps(tier_caption(1)) in page  # PyVis JSON-escapes the "·"
        for nid, (x, y) in positions.items():
            assert f'"id": "{nid}"' in page
            assert f'"x": {x}, "y": {y}' in page or (f'"x": {x}' in page and f'"y": {y}' in page)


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


BRUTE_FORCE = "sample_alert.json"  # mock_bruteforce.json is empty; same T1110 alert


@pytest.mark.parametrize("preset", PRESETS)
def test_default_entry_node_gives_multi_step_replay(preset):
    alert = json.loads((MOCK_DIR / BRUTE_FORCE).read_text(encoding="utf-8"))
    original = dict(alert)
    company = load_preset_topology(preset)
    entry, _ = default_entry_node(company, alert)

    sim = run_twin_simulation(preset, with_entry_node(alert, entry))

    assert entry in {n.id for n in company.nodes}
    assert sim["timeline_steps"][0]["node_id"] == entry
    assert len(sim["timeline_steps"]) > 1
    assert alert == original  # the loaded alert is not modified


def test_default_entry_node_prefers_alert_then_outer_endpoint():
    alert = json.loads((MOCK_DIR / BRUTE_FORCE).read_text(encoding="utf-8"))
    assert default_entry_node(load_preset_topology("fincorp_enterprise"), alert) == ("employee_pc_1", True)
    assert default_entry_node(load_preset_topology("medicare_hospital"), alert) == ("reception_pc", False)
    # shopkart has no endpoints: first non-firewall node in tiers 1-2
    assert default_entry_node(load_preset_topology("shopkart_ecommerce"), alert) == ("public_web_app", False)
