import copy
from pathlib import Path
from typing import Union

from shared.schemas import CompanyGraph, ThreatAlert, SimulationResult
from backend.twin_module.graph_builder import load_company_from_file
from backend.twin_module.propagator import simulate_propagation

TOPOLOGY_DIR = Path(__file__).resolve().parent.parent / "data" / "topologies"


def list_preset_topologies() -> list[str]:
    if not TOPOLOGY_DIR.exists():
        return []
    return sorted([f.stem for f in TOPOLOGY_DIR.glob("*.json")])


def load_preset_topology(topology_name: str) -> CompanyGraph:
    filepath = TOPOLOGY_DIR / f"{topology_name}.json"
    if not filepath.exists():
        raise FileNotFoundError(f"Preset topology '{topology_name}' not found in {TOPOLOGY_DIR}")
    return load_company_from_file(str(filepath))


def run_twin_simulation(
    company_input: Union[CompanyGraph, dict, str],
    alert_input: Union[ThreatAlert, dict],
    start_time: str = "09:00",
) -> dict:
    if isinstance(company_input, str):
        company = load_preset_topology(company_input)
    else:
        company = company_input

    result: SimulationResult = simulate_propagation(
        company_input=company,
        alert_input=alert_input,
        start_time=start_time,
    )
    return result.model_dump()


def resimulate_with_mitigations(
    company_input: Union[CompanyGraph, dict],
    alert_input: Union[ThreatAlert, dict],
    mitigations: list[dict],
    start_time: str = "09:00",
) -> dict:
    """
    Helper for Member 3's What-If Engine:
    Clones the company topology, applies selected security controls, and re-runs BFS propagation.
    Supported actions: 'PATCH', 'ENABLE_MFA', 'ENABLE_EDR', 'ISOLATE'
    """
    base_dict = (
        company_input.model_dump()
        if isinstance(company_input, CompanyGraph)
        else copy.deepcopy(company_input)
    )

    isolated_nodes = set()

    for fix in mitigations:
        target_id = fix.get("node_id")
        action = fix.get("action", "").upper()

        for node in base_dict["nodes"]:
            if node["id"] == target_id:
                if action == "PATCH":
                    node["is_patched"] = True
                    node["vulnerability_score"] = round(node["vulnerability_score"] * 0.35, 2)
                elif action == "ENABLE_MFA":
                    node["mfa_enabled"] = True
                elif action == "ENABLE_EDR":
                    node["edr_active"] = True
                elif action == "ISOLATE":
                    isolated_nodes.add(target_id)

    if isolated_nodes:
        base_dict["edges"] = [
            edge
            for edge in base_dict["edges"]
            if edge["source"] not in isolated_nodes and edge["target"] not in isolated_nodes
        ]

    return run_twin_simulation(base_dict, alert_input, start_time=start_time)