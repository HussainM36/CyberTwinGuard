import copy
import pytest
from backend.twin_module.graph_builder import build_nx_graph
from backend.twin_module.twin_service import run_twin_simulation, resimulate_with_mitigations


def build_ecommerce_cloud_topology() -> dict:
    """
    Brand-new topology not stored in any preset file:
    WAF -> Public Web App -> API Gateway -> Auth Service / Payment Service -> Order DB & Customer PII DB
    """
    return {
        "company_id": "comp_shopkart",
        "company_name": "ShopKart E-Commerce",
        "nodes": [
            {
                "id": "cloud_waf",
                "label": "Cloud WAF",
                "type": "firewall",
                "tier": 1,
                "criticality": "HIGH",
                "is_patched": True,
                "mfa_enabled": True,
                "edr_active": True,
                "vulnerability_score": 0.20,
                "open_ports": [443],
                "hourly_loss": 30000,
                "customers_impacted": 0,
            },
            {
                "id": "public_web_app",
                "label": "Storefront Web App",
                "type": "server",
                "tier": 2,
                "criticality": "HIGH",
                "is_patched": False,
                "mfa_enabled": False,
                "edr_active": False,
                "vulnerability_score": 0.86,
                "open_ports": [80, 443, 22],
                "hourly_loss": 80000,
                "customers_impacted": 3000,
            },
            {
                "id": "api_gateway",
                "label": "Internal API Gateway",
                "type": "server",
                "tier": 3,
                "criticality": "CRITICAL",
                "is_patched": False,
                "mfa_enabled": False,
                "edr_active": True,
                "vulnerability_score": 0.82,
                "open_ports": [443, 445],
                "hourly_loss": 100000,
                "customers_impacted": 4000,
            },
            {
                "id": "payment_service",
                "label": "Payment Microservice",
                "type": "server",
                "tier": 3,
                "criticality": "CRITICAL",
                "is_patched": True,
                "mfa_enabled": True,
                "edr_active": True,
                "vulnerability_score": 0.70,
                "open_ports": [443],
                "hourly_loss": 150000,
                "customers_impacted": 5000,
            },
            {
                "id": "customer_pii_db",
                "label": "Customer PII Database",
                "type": "database",
                "tier": 4,
                "criticality": "CRITICAL",
                "is_patched": False,
                "mfa_enabled": False,
                "edr_active": False,
                "vulnerability_score": 0.90,
                "open_ports": [5432, 1433],
                "hourly_loss": 200000,
                "customers_impacted": 12000,
            },
        ],
        "edges": [
            {"source": "cloud_waf", "target": "public_web_app", "protocol": "HTTPS", "port": 443, "firewall_filtered": True},
            {"source": "public_web_app", "target": "api_gateway", "protocol": "SMB", "port": 445, "firewall_filtered": False},
            {"source": "api_gateway", "target": "payment_service", "protocol": "HTTPS", "port": 443, "firewall_filtered": True},
            {"source": "api_gateway", "target": "customer_pii_db", "protocol": "SQL", "port": 5432, "firewall_filtered": False},
        ],
    }


def test_dynamic_graph_construction():
    """1. Verifies any custom company dictionary converts into a valid NetworkX DiGraph."""
    company = build_ecommerce_cloud_topology()
    G = build_nx_graph(company)

    assert G.number_of_nodes() == 5
    assert G.number_of_edges() == 4
    assert G.nodes["customer_pii_db"]["x"] == 4 * 260
    assert G.has_edge("api_gateway", "customer_pii_db")


def test_same_topology_different_attack_settings():
    """
    2. Runs a real-world Web Exploit -> Lateral Pivot -> SQL Exfiltration attack
    and proves changing ports, firewall rules, or confidence dynamically changes the outcome.
    """
    company = build_ecommerce_cloud_topology()

    web_exploit_alert = {
        "alert_id": "ALT-WEB-01",
        "timestamp": "10:00",
        "threat_type": "Remote Code Execution (Web Exploit)",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "confidence": 0.94,
        "severity": "CRITICAL",
        "entry_node_id": "public_web_app",
    }

    # Scenario A: Unpatched API Gateway & Open SQL Port -> Breaches Customer PII DB, Payment Service stays safe
    res_unpatched = run_twin_simulation(company, web_exploit_alert, start_time="10:00")
    assert "public_web_app" in res_unpatched["compromised_nodes"]
    assert "api_gateway" in res_unpatched["compromised_nodes"]
    assert "customer_pii_db" in res_unpatched["compromised_nodes"]
    assert "payment_service" not in res_unpatched["compromised_nodes"]

    # Scenario B: Close SQL port 5432 on Customer PII DB -> Attack cannot exploit SQL edge
    closed_port_company = copy.deepcopy(company)
    for node in closed_port_company["nodes"]:
        if node["id"] == "customer_pii_db":
            node["open_ports"] = []  # SQL port closed

    res_port_closed = run_twin_simulation(closed_port_company, web_exploit_alert, start_time="10:00")
    assert "customer_pii_db" not in res_port_closed["compromised_nodes"]
    assert res_port_closed["threat_score"] < res_unpatched["threat_score"]

    # Scenario C: Isolate API Gateway -> Stops spread immediately after Public Web App
    res_isolated = resimulate_with_mitigations(
        company,
        web_exploit_alert,
        mitigations=[{"node_id": "api_gateway", "action": "ISOLATE"}],
        start_time="10:00",
    )
    assert res_isolated["compromised_nodes"] == ["public_web_app"]
    assert res_isolated["total_affected"] == 1


def test_invalid_edge_raises_error():
    """3. Ensures malformed company topologies from UI inputs are caught cleanly."""
    bad_company = build_ecommerce_cloud_topology()
    bad_company["edges"].append(
        {"source": "api_gateway", "target": "non_existent_server", "protocol": "RDP", "port": 3389, "firewall_filtered": False}
    )
    with pytest.raises(ValueError, match="node missing in topology"):
        build_nx_graph(bad_company)


if __name__ == "__main__":
    comp = build_ecommerce_cloud_topology()
    alert = {
        "alert_id": "ALT-WEB-01",
        "timestamp": "10:00",
        "threat_type": "Remote Code Execution (Web Exploit)",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "confidence": 0.94,
        "severity": "CRITICAL",
        "entry_node_id": "public_web_app",
    }

    print("\n--- RUN 1: Default Vulnerable ShopKart Cloud Topology ---")
    r1 = run_twin_simulation(comp, alert, start_time="10:00")
    print(f"Threat Score: {r1['threat_score']}/100 | Compromised: {r1['compromised_nodes']} | At Risk: {r1['at_risk_nodes']}")
    for s in r1["timeline_steps"]:
        print(f"  [{s['time']}] {s['node_label']} -> {s['status']} (Prob: {s['spread_probability']}) | {s['action']}")

    print("\n--- RUN 2: Same Topology After Patching & Enabling MFA on API Gateway ---")
    r2 = resimulate_with_mitigations(
        comp,
        alert,
        mitigations=[
            {"node_id": "api_gateway", "action": "PATCH"},
            {"node_id": "api_gateway", "action": "ENABLE_MFA"},
        ],
        start_time="10:00",
    )
    print(f"Threat Score: {r2['threat_score']}/100 | Compromised: {r2['compromised_nodes']} | At Risk: {r2['at_risk_nodes']}")
    for s in r2["timeline_steps"]:
        print(f"  [{s['time']}] {s['node_label']} -> {s['status']} (Prob: {s['spread_probability']}) | {s['action']}")