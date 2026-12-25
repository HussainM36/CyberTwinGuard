from typing import Tuple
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
    "T1498": 0.15,      # Network DoS: impacts availability at entry, does not pivot laterally
    "T1499": 0.15,      # Endpoint DoS
    "T1046": 0.45,      # PortScan: probes neighbors (AT_RISK) but rarely compromises deep DBs
    "T1595": 0.45,      # Active Scanning
    "T1110": 1.00,      # Brute Force -> Credential Pivot
    "T1486": 1.25,      # Ransomware -> Aggressive SMB/RDP lateral encryption
    "T1021": 1.10,      # Remote Services Lateral Movement
    "T1190": 1.00,      # Public/Internal Web App Exploit (RCE)
    "T1041": 1.12,      # SQL Injection & Data Exfiltration
    "T1557": 1.20,      # AiTM Phishing & MFA Session Cookie Hijack
    "T1068": 1.30,      # Edge / VPN Appliance Zero-Day Exploitation
    "T1685": 1.18,      # ATT&CK v20 Defense Impairment (Disable or Modify Tools)
    "T1078.004": 1.15,  # Shadow API & Cloud/OAuth Token Hijacking
}

# Attack-specific path routing profiles (Standard + 2026 MITRE ATT&CK v20.2 threats)
ATTACK_PATH_PROFILES = {
    "T1110": {  # Brute Force: remote logins, then pivots using stolen creds to DB
        "preferred_protocols": {"SSH", "RDP", "LDAP", "SMB"},
        "preferred_ports": {22, 3389, 389, 445},
        "preferred_targets": {"endpoint", "server", "database"},
        "mismatch_penalty": 0.75,
        "bypasses_mfa": False,
        "impairs_edr": False,
    },
    "T1486": {  # Ransomware: spreads aggressively over Windows file shares & remote desktop
        "preferred_protocols": {"SMB", "RDP"},
        "preferred_ports": {445, 139, 3389},
        "preferred_targets": {"endpoint", "server", "database"},
        "mismatch_penalty": 0.45,
        "bypasses_mfa": False,
        "impairs_edr": False,
    },
    "T1190": {  # Remote Code Execution: web/API exploit that can pivot to SQL DB
        "preferred_protocols": {"HTTP", "HTTPS", "SSH", "SQL"},
        "preferred_ports": {80, 443, 8000, 8080, 8501, 22, 1433, 5432},
        "preferred_targets": {"server", "firewall", "database"},
        "mismatch_penalty": 0.70,
        "bypasses_mfa": False,
        "impairs_edr": False,
    },
    "T1041": {  # SQL Injection & Exfiltration: targets API middleware & databases directly
        "preferred_protocols": {"SQL", "HTTP", "HTTPS"},
        "preferred_ports": {1433, 5432, 3306, 80, 443},
        "preferred_targets": {"database", "server"},
        "mismatch_penalty": 0.40,
        "bypasses_mfa": False,
        "impairs_edr": False,
    },
    "T1557": {  # 2026 AiTM Session Hijack: steals authenticated session cookies (bypasses MFA)
        "preferred_protocols": {"HTTPS", "HTTP", "LDAP"},
        "preferred_ports": {443, 80, 389},
        "preferred_targets": {"server", "endpoint"},
        "mismatch_penalty": 0.55,
        "bypasses_mfa": True,
        "impairs_edr": False,
    },
    "T1068": {  # 2026 Edge/VPN Zero-Day: punches through perimeter & unpatched edge appliances
        "preferred_protocols": {"HTTPS", "SSH", "RDP"},
        "preferred_ports": {443, 22, 3389},
        "preferred_targets": {"firewall", "server"},
        "mismatch_penalty": 0.50,
        "bypasses_mfa": True,
        "impairs_edr": False,
    },
    "T1685": {  # 2026 Defense Impairment (TA0112): disables or modifies security tools
        "preferred_protocols": {"SMB", "LDAP", "RDP", "SSH"},
        "preferred_ports": {445, 389, 3389, 22},
        "preferred_targets": {"server", "database", "endpoint"},
        "mismatch_penalty": 0.55,
        "bypasses_mfa": False,
        "impairs_edr": True,
    },
    "T1078.004": {  # 2026 Shadow API & Cloud Token Hijacking: uses stolen bearer tokens
        "preferred_protocols": {"HTTPS", "HTTP", "SQL"},
        "preferred_ports": {443, 80, 8080, 1433, 5432},
        "preferred_targets": {"server", "database"},
        "mismatch_penalty": 0.45,
        "bypasses_mfa": True,
        "impairs_edr": False,
    },
}


def compute_spread_probability(
    target_node: dict, edge_data: dict, alert: ThreatAlert
) -> float:
    mitre_code = alert.mitre_id.upper().strip()
    lateral_factor = ATTACK_LATERAL_FACTOR.get(mitre_code, 1.0)
    base_prob = alert.confidence * target_node.get("vulnerability_score", 0.5) * lateral_factor

    protocol = edge_data.get("protocol", "").upper()
    port = edge_data.get("port")
    open_ports = target_node.get("open_ports", [])
    target_type = target_node.get("type", "server").lower()

    port_closed = port is not None and port not in open_ports
    proto_mult = PROTOCOL_MULTIPLIERS.get(protocol, 1.0)
    if port_closed:
        proto_mult *= 0.45

    # Apply attack-specific protocol & hardware affinity so each attack takes a distinct path
    profile = ATTACK_PATH_PROFILES.get(mitre_code)
    bypasses_mfa = False
    impairs_edr = False

    if profile:
        bypasses_mfa = profile["bypasses_mfa"]
        impairs_edr = profile["impairs_edr"]
        proto_match = (not port_closed) and (
            (protocol in profile["preferred_protocols"])
            or (port is not None and port in profile["preferred_ports"])
        )
        target_match = target_type in profile["preferred_targets"]

        if proto_match and target_match:
            proto_mult *= 1.22
        elif proto_match or target_match:
            proto_mult *= 1.0
        else:
            proto_mult *= profile["mismatch_penalty"]

    prob = base_prob * proto_mult

    # Host & edge defense reductions (accounting for 2026 MFA-bypass & EDR-impairment attacks)
    if target_node.get("mfa_enabled") and not bypasses_mfa:
        prob *= 1.0 - DEFENSE_REDUCTIONS["mfa_enabled"]
    if target_node.get("is_patched") and mitre_code != "T1068":
        prob *= 1.0 - DEFENSE_REDUCTIONS["is_patched"]
    if target_node.get("edr_active") and not impairs_edr:
        prob *= 1.0 - DEFENSE_REDUCTIONS["edr_active"]
    if edge_data.get("firewall_filtered") and mitre_code != "T1068":
        prob *= 1.0 - DEFENSE_REDUCTIONS["firewall_filtered"]

    return round(min(max(prob, 0.0), 0.99), 3)


def get_hop_mitre_details(
    target_node: dict, protocol: str, mitre_id: str = ""
) -> Tuple[str, str]:
    node_type = target_node.get("type", "server").lower()
    label = target_node.get("label", "Target Host")
    code = mitre_id.upper().strip()

    if code == "T1557":
        return "T1557 — AiTM Session Hijack", f"Stole MFA Session Token & Pivoted to {label} via {protocol}"
    if code == "T1068":
        return "T1068 — Zero-Day Edge Exploit", f"Exploited Unpatched Edge/Service Flaw on {label} via {protocol}"
    if code == "T1685":
        return "T1685 — Defense Impairment (TA0112)", f"Impaired EDR & Security Controls on {label} via {protocol}"
    if code == "T1078.004":
        return "T1078.004 — Cloud/API Token Hijack", f"Authenticated with Stolen API Bearer Token on {label} via {protocol}"
    if code == "T1041":
        return "T1041 — SQL Injection & Exfiltration", f"Queried & Extracted Sensitive Records from {label} via {protocol}"
    if code == "T1486":
        return "T1486 — Ransomware Lateral Encryption", f"Propagated File-Encrypting Worm to {label} via {protocol}"
    if code == "T1190":
        return "T1190 — Remote Code Execution", f"Executed Arbitrary Web/Service Payload on {label} via {protocol}"
    if code == "T1110":
        return "T1110 — Credential Brute Force", f"Compromised Remote Login Credentials on {label} via {protocol}"

    mitre_tech, base_action = HOP_MITRE_STAGES.get(
        node_type, ("T1021 — Remote Services", "Lateral Movement Detected")
    )
    action = f"{base_action} ({label}) via {protocol}"
    return mitre_tech, action