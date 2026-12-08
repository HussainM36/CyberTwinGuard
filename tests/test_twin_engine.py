import json
from backend.twin_module.twin_service import (
    list_preset_topologies,
    load_preset_topology,
    run_twin_simulation,
    resimulate_with_mitigations,
)


def test_preset_topologies_load():
    presets = list_preset_topologies()
    assert "fincorp_enterprise" in presets
    assert "medicare_hospital" in presets


def test_fincorp_bruteforce_and_whatif():
    company = load_preset_topology("fincorp_enterprise")
    with open("shared/mock_data/sample_alert.json", "r", encoding="utf-8") as f:
        alert = json.load(f)

    baseline = run_twin_simulation(company, alert)
    assert "employee_pc_1" in baseline["compromised_nodes"]
    assert "finance_server" in baseline["compromised_nodes"]
    assert "central_database" in baseline["compromised_nodes"]
    assert "backup_vault" not in baseline["compromised_nodes"]

    mitigated = resimulate_with_mitigations(
        company,
        alert,
        mitigations=[
            {"node_id": "finance_server", "action": "PATCH"},
            {"node_id": "finance_server", "action": "ENABLE_MFA"},
        ],
    )
    assert "central_database" not in mitigated["compromised_nodes"]
    assert mitigated["total_affected"] < baseline["total_affected"]


def test_hospital_ransomware_spread():
    company = load_preset_topology("medicare_hospital")
    with open("shared/mock_data/mock_ransomware.json", "r", encoding="utf-8") as f:
        alert = json.load(f)

    result = run_twin_simulation(company, alert, start_time="11:15")
    assert result["compromised_nodes"] == [
        "reception_pc",
        "appointment_server",
        "ehr_patient_db",
    ]
    assert result["node_risk_map"]["ehr_patient_db"] == "CRITICAL"


def test_perimeter_firewall_blocks_external_probe():
    company = load_preset_topology("fincorp_enterprise")
    with open("shared/mock_data/mock_blocked_attack.json", "r", encoding="utf-8") as f:
        alert = json.load(f)

    result = run_twin_simulation(company, alert, start_time="14:30")
    assert result["compromised_nodes"] == ["perimeter_firewall"]
    assert result["total_affected"] == 1