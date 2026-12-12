"""Scenario setup for the attack replay: pick the entry node. Pure Python (no streamlit)."""

import copy
from typing import Any

from shared.utils import slugify_id


def _company_dict(company: Any) -> dict:
    return company.model_dump() if hasattr(company, "model_dump") else company


def default_entry_node(company: Any, alert: dict) -> tuple[str, bool]:
    """Return (node_id, alert_entry_found).

    Order: the alert's own entry_node_id if it exists in the topology; else the first
    tier-1/2 endpoint; else the first tier-1/2 node that isn't a firewall; else the
    first tier-1 node; else the first node. Ties keep topology-file order.
    """
    nodes = _company_dict(company)["nodes"]
    ids = [n["id"] for n in nodes]
    wanted = slugify_id(str(alert.get("entry_node_id", "")))
    if wanted in ids:
        return wanted, True

    outer = [n for n in nodes if n.get("tier", 99) <= 2]
    for candidates in (
        [n for n in outer if str(n.get("type", "")).lower() == "endpoint"],
        [n for n in outer if str(n.get("type", "")).lower() != "firewall"],
        [n for n in nodes if n.get("tier") == 1],
        nodes,
    ):
        if candidates:
            return candidates[0]["id"], False
    raise ValueError("Topology has no nodes.")


def with_entry_node(alert: dict, node_id: str) -> dict:
    """Copy of ``alert`` with entry_node_id replaced; the original is not modified."""
    patched = copy.deepcopy(alert)
    patched["entry_node_id"] = node_id
    return patched
