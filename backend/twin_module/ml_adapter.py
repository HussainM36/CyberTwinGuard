import logging
import math
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("cybertwinguard.ml_adapter")

# Ensure ml_engine/ is on sys.path so Clarice's internal `from detect import MITRE_MAP` works
_ML_ENGINE_DIR = str(Path(__file__).resolve().parents[2] / "ml_engine")
if _ML_ENGINE_DIR not in sys.path:
    sys.path.insert(0, _ML_ENGINE_DIR)

from contracts import LAB_NODE_MAP, to_threat_alerts  # noqa: E402
from shared.schemas import ThreatAlert  # noqa: E402

THREAT_TO_MITRE_MAP = {
    "DoS/DDoS": ("T1498", "Network Denial of Service"),
    "PortScan": ("T1046", "Network Service Discovery"),
    "Credential Dumping": ("T1003", "OS Credential Dumping"),
    "Brute Force": ("T1110", "Brute Force"),
    "Ransomware": ("T1486", "Data Encrypted for Impact"),
    "Remote Code Execution": ("T1190", "Exploit Public-Facing Application"),
    "SQL Injection": ("T1041", "Exfiltration Over C2 Channel"),
    "Insider threat": ("T1078.004", "Cloud Accounts"),
    "AiTM": ("T1557", "Adversary-in-the-Middle"),
    "Defense Impairment": ("T1685", "Disable or Modify Tools"),
}

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

# Tracks recent alerts for sliding-window deduplication: {(entry_node_id, mitre_id): last_seen_epoch}
_RECENT_ALERT_CACHE: dict[tuple[str, str], float] = {}


def _sanitize_confidence(raw_value: Any, default: float = 0.85) -> float:
    """Safely converts confidence to a finite float in [0.0, 1.0]."""
    try:
        val = float(raw_value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(val):
        return default
    return min(max(val, 0.0), 1.0)


def reset_dedup_cache() -> None:
    """Clears the sliding-window deduplication cache (useful between demo runs)."""
    _RECENT_ALERT_CACHE.clear()


def deduplicate_alerts(
    alerts: list[dict],
    window_seconds: float = 30.0,
) -> list[dict]:
    """
    Filters out duplicate (entry_node_id, mitre_id) alerts received within window_seconds
    to prevent alert storms from continuously resetting the Digital Twin animation.
    """
    now = time.monotonic()
    unique: list[dict] = []

    for alert in alerts:
        key = (str(alert.get("entry_node_id", "")), str(alert.get("mitre_id", "")))
        last_seen = _RECENT_ALERT_CACHE.get(key)
        if last_seen is not None and (now - last_seen) < window_seconds:
            logger.debug("Dropped duplicate alert %s within %.1fs window", key, window_seconds)
            continue
        _RECENT_ALERT_CACHE[key] = now
        unique.append(alert)

    return unique


def get_fallback_node_id(company_graph: dict) -> str:
    """Returns the first non-firewall node ID, or the first available node ID."""
    nodes = company_graph.get("nodes", [])
    return next(
        (n["id"] for n in nodes if n.get("type") != "firewall"),
        nodes[0]["id"] if nodes else "unknown_node",
    )


def incidents_to_twin_alerts(
    incidents: list[Any],
    company_graph: dict,
    node_map: dict[str, str] | None = None,
    min_priority: str = "medium",
    threat_type_map: dict[str, str] | None = None,
    dedup_window_seconds: float = 30.0,
) -> list[dict]:
    """
    Primary integration path: converts Clarice's detect() Incident objects
    using ml_engine/contracts.py into sanitized, deduplicated, chronologically
    sorted ThreatAlert dicts ready for run_twin_simulation().
    """
    fallback_node = get_fallback_node_id(company_graph)
    active_map = node_map if node_map is not None else LAB_NODE_MAP
    valid_node_ids = {n["id"] for n in company_graph.get("nodes", [])}

    alerts = to_threat_alerts(
        incidents,
        node_map=active_map,
        default_node=fallback_node,
        min_priority=min_priority,
        threat_type_map=threat_type_map,
        validate=True,
    )

    cleaned: list[dict] = []
    for alert in alerts:
        alert["confidence"] = _sanitize_confidence(alert.get("confidence"))
        if alert["entry_node_id"] not in valid_node_ids:
            logger.warning(
                "Unmapped entry_node_id '%s' not in active topology; falling back to '%s' (check DHCP/node_map).",
                alert["entry_node_id"],
                fallback_node,
            )
            alert["entry_node_id"] = fallback_node
        cleaned.append(alert)

    # Sort out-of-order alerts chronologically by HH:MM timestamp
    cleaned.sort(key=lambda a: str(a.get("timestamp", "00:00")))

    if dedup_window_seconds > 0:
        cleaned = deduplicate_alerts(cleaned, window_seconds=dedup_window_seconds)

    return cleaned


def ml_alert_to_threat_alert(
    ml_output: dict,
    node_map: dict[str, str] | None = None,
    fallback_node_id: str = "unknown_node",
) -> ThreatAlert:
    """
    Fallback translator for raw alert dictionaries (e.g. from CSV streams,
    mock payloads, or REST webhooks) into a validated ThreatAlert model.
    """
    active_map = node_map if node_map is not None else LAB_NODE_MAP

    raw_host = str(
        ml_output.get("src_ip") or ml_output.get("host") or ml_output.get("entity") or ""
    ).strip()
    if raw_host in active_map:
        entry_node_id = active_map[raw_host]
    elif ml_output.get("entry_node_id"):
        entry_node_id = str(ml_output["entry_node_id"]).strip()
    else:
        logger.warning(
            "Unmapped host/IP '%s' in ML alert; falling back to '%s'.",
            raw_host or "<empty>",
            fallback_node_id,
        )
        entry_node_id = fallback_node_id

    threat_type = str(ml_output.get("threat_type") or "Unknown Threat").strip()
    default_mitre_id, default_mitre_name = THREAT_TO_MITRE_MAP.get(
        threat_type, ("T1021", "Remote Services")
    )
    mitre_id = str(ml_output.get("mitre_id") or default_mitre_id).strip()
    mitre_name = str(ml_output.get("mitre_name") or default_mitre_name).strip()

    severity = str(ml_output.get("severity") or "HIGH").upper().strip()
    if severity not in VALID_SEVERITIES:
        severity = "HIGH"

    confidence = _sanitize_confidence(ml_output.get("confidence", 0.85))

    return ThreatAlert(
        alert_id=str(ml_output.get("alert_id") or "ALT-ML-LIVE"),
        timestamp=str(ml_output.get("timestamp") or datetime.now().strftime("%H:%M")),
        threat_type=threat_type,
        mitre_id=mitre_id,
        mitre_name=mitre_name,
        confidence=confidence,
        severity=severity,
        entry_node_id=entry_node_id,
    )


def single_dict_to_alert(alert_dict: dict) -> dict:
    """Validates a single already-converted alert dictionary against ThreatAlert."""
    return ThreatAlert(**alert_dict).model_dump()


def load_ml_detectors(include_sigma_paths: list[str] | None = None) -> list[Any]:
    """
    Loads Clarice's trained ML detectors using absolute paths under ml_engine/models/.
    """
    import detect as ml_detect

    models_dir = Path(_ML_ENGINE_DIR) / "models"
    detectors: list[Any] = []

    specs = [
        (ml_detect.Ids2017Detector, {"path": str(models_dir / "threat_model_ids2017_final.pkl")}),
        (ml_detect.AnomalyDetector, {"path": str(models_dir / "anomaly_ids2017.pkl")}),
        (ml_detect.CertDetector, {"path": str(models_dir / "threat_model_cert42_v2.pkl")}),
        (ml_detect.PromptInjectionDetector, {"model": str(models_dir / "prompt_injection_v2.pkl")}),
        (ml_detect.HostRulesDetector, {}),
    ]

    for cls, kwargs in specs:
        try:
            detectors.append(cls(**kwargs))
        except Exception as exc:
            logger.warning("Skipping %s (could not load): %s", cls.__name__, exc)

    if include_sigma_paths:
        try:
            detectors.append(ml_detect.SigmaDetector(paths=include_sigma_paths))
        except Exception as exc:
            logger.warning("Skipping SigmaDetector: %s", exc)

    return detectors


def run_live_ml_detection(
    inputs: dict[str, Any],
    company_graph: dict,
    detectors: list[Any] | None = None,
    node_map: dict[str, str] | None = None,
    min_priority: str = "medium",
    dedup_window_seconds: float = 0.0,
) -> tuple[list[dict], float]:
    """
    Runs Clarice's real ml_engine/detect.py pipeline end-to-end and returns:
      (validated_twin_alerts, elapsed_ms)
    """
    import detect as ml_detect

    t0 = time.perf_counter()
    active_detectors = detectors if detectors is not None else load_ml_detectors()
    incidents = ml_detect.detect(inputs, active_detectors)
    alerts = incidents_to_twin_alerts(
        incidents,
        company_graph=company_graph,
        node_map=node_map,
        min_priority=min_priority,
        dedup_window_seconds=dedup_window_seconds,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return alerts, round(elapsed_ms, 2)