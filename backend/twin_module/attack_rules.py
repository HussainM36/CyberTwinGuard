from shared.schemas import ThreatAlert
from backend.twin_module.config import (
    DEFENSE_REDUCTIONS,
    PROTOCOL_MULTIPLIERS,
)

HOP_MITRE_STAGES = {
    "endpoint": ("T1021 — Remote Services", "Lateral Movement to Workstation"),
    "server": ("T1003 / T1021 — Credential Dumping & Lateral Movement", "Attacker Pivots to Server"),
    "database": ("T1041 — Exfiltration Over C2 / Unauthorized Query", "Database Compromise & Data Staging"),
    "firewall": ("T1190 — Exploit Public-Facing Application", "Perimeter Firewall Probed"),
}

# Attack behaviors: non-lateral attacks (DDoS, PortScan) decay rapidly across internal hops
ATTACK_LATERAL_FACTOR = {
    "T1498": 0.15,  # Network DoS: impacts availability at entry, does not pivot laterally
    "T1499": 0.15,  # Endpoint DoS
    "T1046": 0.45,  # PortScan: probes neighbors (AT_RISK) but rarely compromises deep DBs
    "T1595": 0.45,  # Active Scanning
    "T1110": 1.00,  # Brute Force -> Credential Pivot
    "T1486": 1.15,  # Ransomware -> Aggressive lateral encryption
    "T1021": 1.10,  # Lateral Movement
    "T1190": 1.00,  # Public App Exploit
    "T1041": 1.05,  # Data Exfiltration
}


def compute_spread_probability(
    target_node: dict, edge_data: dict, alert: ThreatAlert
) -> float:
    lateral_factor = ATTACK_LATERAL_FACTOR.get(alert.mitre_id.upper(), 1.0)
    base_prob = alert.confidence * target_node.get("vulnerability_score", 0.5) * lateral_factor

    protocol = edge_data.get("protocol", "").upper()
    port = edge_data.get("port")
    open_ports = target_node.get("open_ports", [])

    proto_mult = PROTOCOL_MULTIPLIERS.get(protocol, 1.0)
    if port is not None and port not in open_ports:
        proto_mult *= 0.45

    prob = base_prob * proto_mult

    if target_node.get("mfa_enabled"):
        prob *= 1.0 - DEFENSE_REDUCTIONS["mfa_enabled"]
    if target_node.get("is_patched"):
        prob *= 1.0 - DEFENSE_REDUCTIONS["is_patched"]
    if target_node.get("edr_active"):
        prob *= 1.0 - DEFENSE_REDUCTIONS["edr_active"]
    if edge_data.get("firewall_filtered"):
        prob *= 1.0 - DEFENSE_REDUCTIONS["firewall_filtered"]

    return round(min(max(prob, 0.0), 0.99), 3)


def get_hop_mitre_details(target_node: dict, protocol: str) -> tuple[str, str]:
    node_type = target_node.get("type", "server").lower()
    mitre_tech, base_action = HOP_MITRE_STAGES.get(
        node_type, ("T1021 — Remote Services", "Lateral Movement Detected")
    )
    action = f"{base_action} ({target_node.get('label')}) via {protocol}"
    return mitre_tech, action