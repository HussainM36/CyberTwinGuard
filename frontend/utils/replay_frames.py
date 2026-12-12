"""Turn a twin SimulationResult into replay frames (Module 11 - Attack Replay).

Pure Python: no streamlit import, so it can be unit-tested and reused by the PDF report.

Two corrections are applied on top of the raw ``timeline_steps``:
  * Steps are ordered by ``step`` (not ``time``: step 1's time string is formatted
    differently from later steps).
  * ``BLOCKED`` is sticky. The propagator writes it only into the snapshot of the step
    that blocked the node; later snapshots show that node as SAFE again.
"""

from typing import Any

STATUS_SAFE = "SAFE"
STATUS_BLOCKED = "BLOCKED"
STATUS_COMPROMISED = "COMPROMISED"
STATUS_AT_RISK = "AT_RISK"


def _as_dict(sim_result: Any) -> dict:
    if hasattr(sim_result, "model_dump"):
        return sim_result.model_dump()
    return sim_result


def build_frames(sim_result: Any) -> list[dict]:
    """Return one frame per timeline step, in step order.

    Each frame contains:
      index, step, time, source_node_id, node_id, node_label, event_status,
      event_color, action, mitre_technique, mitre_id, mitre_name,
      spread_probability, hop, node_hops ({node_id: hop} for nodes reached so far),
      node_states ({node_id: {"status", "color"}}, with BLOCKED kept),
      compromised / at_risk / blocked (sorted node-id lists for this frame).
    """
    result = _as_dict(sim_result)
    steps = sorted(result.get("timeline_steps", []), key=lambda s: s["step"])

    hops: dict[str, int] = {}  # attacker positions (compromised nodes) -> hop depth
    node_hops: dict[str, int] = {}  # every node touched so far -> hop at which it was reached
    blocked: dict[str, dict[str, str]] = {}  # node_id -> state captured when blocked
    frames: list[dict] = []

    for index, step in enumerate(steps):
        node_id = step["node_id"]
        source = step.get("source_node_id")

        hop = hops.get(source, 0) + 1 if source else 0
        if step["status"] == STATUS_COMPROMISED or source is None:
            hops.setdefault(node_id, hop)
        node_hops.setdefault(node_id, hop)
        mitre_id, mitre_name = _split_mitre(step["mitre_technique"])

        node_states = {nid: dict(state) for nid, state in step["graph_snapshot"].items()}
        if step["status"] == STATUS_BLOCKED:
            blocked[node_id] = dict(
                node_states.get(node_id, {"status": STATUS_BLOCKED, "color": step["color"]})
            )
        for nid, state in blocked.items():
            if node_states.get(nid, {}).get("status", STATUS_SAFE) == STATUS_SAFE:
                node_states[nid] = dict(state)

        frames.append(
            {
                "index": index,
                "step": step["step"],
                "time": step["time"],
                "source_node_id": source,
                "node_id": node_id,
                "node_label": step["node_label"],
                "event_status": step["status"],
                "event_color": step["color"],
                "action": step["action"],
                "mitre_technique": step["mitre_technique"],
                "mitre_id": mitre_id,
                "mitre_name": mitre_name,
                "spread_probability": step["spread_probability"],
                "hop": hop,
                "node_hops": dict(node_hops),
                "node_states": node_states,
                "compromised": _nodes_with(node_states, STATUS_COMPROMISED),
                "at_risk": _nodes_with(node_states, STATUS_AT_RISK),
                "blocked": _nodes_with(node_states, STATUS_BLOCKED),
            }
        )

    return frames


def _split_mitre(technique: str) -> tuple[str, str]:
    """'T1110 — Brute Force' -> ('T1110', 'Brute Force')."""
    for sep in (" — ", " - "):
        if sep in technique:
            mitre_id, name = technique.split(sep, 1)
            return mitre_id.strip(), name.strip()
    return technique.strip(), ""


def _nodes_with(node_states: dict[str, dict[str, str]], status: str) -> list[str]:
    return sorted(nid for nid, state in node_states.items() if state["status"] == status)
