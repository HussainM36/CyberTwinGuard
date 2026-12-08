import json
from collections import defaultdict
from typing import Union
import networkx as nx

from shared.schemas import CompanyGraph
from shared.utils import slugify_id
from backend.twin_module.config import STATUS_SAFE, COLOR_MAP


def load_company_from_file(filepath: str) -> CompanyGraph:
    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)
    return CompanyGraph(**data)


def build_nx_graph(company_input: Union[CompanyGraph, dict]) -> nx.DiGraph:
    company = (
        company_input
        if isinstance(company_input, CompanyGraph)
        else CompanyGraph(**company_input)
    )

    G = nx.DiGraph(
        company_id=company.company_id,
        company_name=company.company_name,
    )

    tier_counts = defaultdict(int)

    for node in company.nodes:
        norm_id = slugify_id(node.id)
        tier_idx = tier_counts[node.tier]
        tier_counts[node.tier] += 1

        node_data = node.model_dump()
        node_data["id"] = norm_id
        node_data["status"] = STATUS_SAFE
        node_data["color"] = COLOR_MAP[STATUS_SAFE]
        node_data["x"] = node.tier * 260
        node_data["y"] = tier_idx * 160

        G.add_node(norm_id, **node_data)

    for edge in company.edges:
        src = slugify_id(edge.source)
        tgt = slugify_id(edge.target)
        if src not in G.nodes or tgt not in G.nodes:
            raise ValueError(f"Invalid edge ({src} -> {tgt}): node missing in topology.")
        G.add_edge(src, tgt, **edge.model_dump())

    return G