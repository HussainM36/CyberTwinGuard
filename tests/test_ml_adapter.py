import time
from types import SimpleNamespace

from backend.twin_module.ml_adapter import (
    deduplicate_alerts,
    incidents_to_twin_alerts,
    ml_alert_to_threat_alert,
    reset_dedup_cache,
)
from backend.twin_module.twin_service import (
    load_preset_topology,
    run_twin_simulation,
)


def setup_function():
    """Ensure every test starts with a clean deduplication cache."""
    reset_dedup_cache()


def test_nan_and_out_of_range_confidence_sanitized():
    alert_nan = ml_alert_to_threat_alert(
        {"src_ip": "192.168.0.103", "threat_type": "Brute Force", "confidence": float("nan")},
        node_map={"192.168.0.103": "branch_ops_pc"},
        fallback_node_id="branch_ops_pc",
    )
    assert alert_nan.confidence == 0.85

    alert_high = ml_alert_to_threat_alert(
        {"src_ip": "192.168.0.103", "threat_type": "Brute Force", "confidence": 1.75},
        node_map={"192.168.0.103": "branch_ops_pc"},
        fallback_node_id="branch_ops_pc",
    )
    assert alert_high.confidence == 1.0

    alert_low = ml_alert_to_threat_alert(
        {"src_ip": "192.168.0.103", "threat_type": "Brute Force", "confidence": -0.4},
        node_map={"192.168.0.103": "branch_ops_pc"},
        fallback_node_id="branch_ops_pc",
    )
    assert alert_low.confidence == 0.0


def test_critical_severity_and_t1078_remapping():
    comp = load_preset_topology("globalbank_enterprise").model_dump()
    fake_inc = SimpleNamespace(
        priority="critical",
        category="Insider threat",
        mitre_id="T1078",
        start="2026-12-25T15:30:00Z",
        entity="192.168.0.103",
        alerts=[SimpleNamespace(confidence=0.94)],
    )
    alerts = incidents_to_twin_alerts(
        [fake_inc],
        comp,
        node_map={"192.168.0.103": "branch_ops_pc"},
        dedup_window_seconds=0,
    )
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "CRITICAL"
    assert alerts[0]["mitre_id"] == "T1078.004"
    assert alerts[0]["entry_node_id"] == "branch_ops_pc"


def test_unknown_ip_fallback():
    alert = ml_alert_to_threat_alert(
        {"src_ip": "10.99.99.99", "threat_type": "Ransomware", "severity": "critical"},
        node_map={"192.168.0.103": "branch_ops_pc"},
        fallback_node_id="branch_ops_pc",
    )
    assert alert.entry_node_id == "branch_ops_pc"
    assert alert.severity == "CRITICAL"


def test_sliding_window_deduplication():
    base = ml_alert_to_threat_alert(
        {"src_ip": "192.168.0.103", "threat_type": "Brute Force", "severity": "high"},
        node_map={"192.168.0.103": "branch_ops_pc"},
        fallback_node_id="branch_ops_pc",
    ).model_dump()
    different_mitre = dict(base, mitre_id="T1486")

    kept = deduplicate_alerts([base, base, different_mitre], window_seconds=30.0)
    assert len(kept) == 2


def test_chronological_sorting_of_out_of_order_incidents():
    comp = load_preset_topology("globalbank_enterprise").model_dump()
    late_inc = SimpleNamespace(
        priority="high",
        category="Brute Force",
        mitre_id="T1110",
        start="2026-12-25T16:10:00Z",
        entity="192.168.0.103",
        alerts=[SimpleNamespace(confidence=0.90)],
    )
    early_inc = SimpleNamespace(
        priority="high",
        category="Credential Dumping",
        mitre_id="T1003.001",
        start="2026-12-25T09:05:00Z",
        entity="192.168.0.101",
        alerts=[SimpleNamespace(confidence=0.92)],
    )
    alerts = incidents_to_twin_alerts(
        [late_inc, early_inc],
        comp,
        node_map={"192.168.0.101": "dmz_banking_portal", "192.168.0.103": "branch_ops_pc"},
        dedup_window_seconds=0,
    )
    assert [a["timestamp"] for a in alerts] == ["09:05", "16:10"]
    assert alerts[0]["mitre_id"] == "T1003"


def test_end_to_end_latency_under_300ms():
    comp = load_preset_topology("globalbank_enterprise").model_dump()
    alert = ml_alert_to_threat_alert(
        {"src_ip": "192.168.0.103", "threat_type": "Insider threat", "severity": "critical", "confidence": 0.94},
        node_map={"192.168.0.103": "branch_ops_pc"},
        fallback_node_id="branch_ops_pc",
    ).model_dump()

    t0 = time.perf_counter()
    res = run_twin_simulation(comp, alert)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert elapsed_ms < 300.0
    assert res["threat_score"] > 0