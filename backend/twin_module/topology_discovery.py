from collections import defaultdict
from typing import List, Dict
from shared.schemas import CompanyGraph, NetworkNode, NetworkEdge
from shared.utils import slugify_id

PORT_PROTOCOL_MAP = {
    22: ("SSH", "server", 3, "HIGH", 0.70),
    80: ("HTTP", "server", 2, "MEDIUM", 0.75),
    443: ("HTTPS", "server", 2, "HIGH", 0.45),
    445: ("SMB", "server", 3, "CRITICAL", 0.85),
    3389: ("RDP", "endpoint", 2, "MEDIUM", 0.82),
    1433: ("SQL", "database", 4, "CRITICAL", 0.88),
    5432: ("SQL", "database", 4, "CRITICAL", 0.86),
    389: ("LDAP", "server", 3, "CRITICAL", 0.80),
}


def infer_node_profile(ip: str, observed_ports: set[int]) -> dict:
    if any(p in observed_ports for p in (1433, 5432, 3306)):
        return {"type": "database", "tier": 4, "criticality": "CRITICAL", "vuln": 0.85, "loss": 120000, "cust": 5000}
    if any(p in observed_ports for p in (445, 389, 22, 80)):
        return {"type": "server", "tier": 3, "criticality": "HIGH", "vuln": 0.78, "loss": 65000, "cust": 1200}
    if ip.endswith(".1") or ip.endswith(".254"):
        return {"type": "firewall", "tier": 1, "criticality": "HIGH", "vuln": 0.25, "loss": 25000, "cust": 0}
    return {"type": "endpoint", "tier": 2, "criticality": "LOW", "vuln": 0.75, "loss": 15000, "cust": 50}


def build_topology_from_traffic_flows(
    flow_records: List[Dict],
    company_id: str = "comp_auto_discovered",
    company_name: str = "Auto-Discovered Enterprise Network",
) -> dict:
    host_ports: Dict[str, set[int]] = defaultdict(set)
    edge_tracker: Dict[tuple[str, str], dict] = {}

    for row in flow_records:
        src_ip = str(row.get("src_ip", "")).strip()
        dst_ip = str(row.get("dst_ip", "")).strip()
        port = int(row.get("dst_port", 443))
        protocol = str(row.get("protocol", PORT_PROTOCOL_MAP.get(port, ("TCP",))[0])).upper()

        if not src_ip or not dst_ip or src_ip == dst_ip:
            continue

        host_ports[src_ip]
        host_ports[dst_ip].add(port)

        edge_key = (src_ip, dst_ip)
        if edge_key not in edge_tracker:
            edge_tracker[edge_key] = {
                "source": slugify_id(f"host_{src_ip}"),
                "target": slugify_id(f"host_{dst_ip}"),
                "protocol": protocol,
                "port": port,
                "firewall_filtered": protocol == "HTTPS",
            }

    nodes: List[NetworkNode] = []
    for ip, ports in host_ports.items():
        profile = infer_node_profile(ip, ports)
        node_id = slugify_id(f"host_{ip}")
        nodes.append(
            NetworkNode(
                id=node_id,
                label=f"{profile['type'].capitalize()} ({ip})",
                type=profile["type"],
                tier=profile["tier"],
                criticality=profile["criticality"],
                is_patched=profile["type"] == "firewall",
                mfa_enabled=profile["type"] == "firewall",
                edr_active=profile["tier"] >= 3,
                vulnerability_score=profile["vuln"],
                open_ports=sorted(list(ports)),
                hourly_loss=profile["loss"],
                customers_impacted=profile["cust"],
            )
        )

    edges = [NetworkEdge(**e) for e in edge_tracker.values()]
    company_graph = CompanyGraph(
        company_id=company_id,
        company_name=company_name,
        nodes=nodes,
        edges=edges,
    )
    return company_graph.model_dump()