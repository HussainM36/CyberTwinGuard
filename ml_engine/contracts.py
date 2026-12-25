"""
contracts.py - Contract 1: ML Engine -> Digital Twin

Turns the Incidents from detect() into the dictionaries that match `ThreatAlert`
(shared/schemas.py):

    {"alert_id": "ALT-001", "timestamp": "09:00", "threat_type": "Brute Force",
     "mitre_id": "T1110", "mitre_name": "Brute Force", "confidence": 0.95,
     "severity": "HIGH", "entry_node_id": "employee_pc_1"}

Usage:
    from detect import detect
    from contracts import to_threat_alerts
    incidents = detect(inputs, detectors)
    alerts = to_threat_alerts(incidents,
                              node_map={"10.0.0.5": "employee_pc_1", "WIN-DC": "domain_controller"},
                              default_node="employee_pc_1")
"""
import re
from datetime import datetime

from detect import MITRE_MAP

ORDER = ["low", "medium", "high", "critical"]

# The twin supports LOW / MEDIUM / HIGH / CRITICAL (confirmed by the twin owner).
SEVERITY = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}

# The twin's propagation engine routes by mitre_id (threat_type is display only). It knows these
# ids: T1498 DoS, T1003 credential dumping, T1078.004 insider, T1110 brute force, T1486 ransomware,
# T1190 web exploit, T1041 SQL injection, T1046 port scan, T1557 AiTM, T1685 defense impairment.
# Unknown ids are safe (the twin falls back to lateral_factor 1.0). Our id -> the id the twin expects:
TWIN_MITRE = {
    "T1003.001": "T1003",      # LSASS dumping -> the twin's "Credential Dumping"
    "T1078": "T1078.004",      # insider threat -> the twin's insider path (its modelling choice)
}

# Lab network (live LAN scan ids are "host_<ip with underscores>").
LAB_NODE_MAP = {
    "192.168.0.1": "host_192_168_0_1",       # lab router
    "192.168.0.101": "host_192_168_0_101",   # main PC (Hussain)
    "192.168.0.103": "host_192_168_0_103",   # laptop (Mazhar)
}

# Technique names we know (approximate - verify on attack.mitre.org). Others fall back to the category.
NAMES = {v[0]: v[1] for v in MITRE_MAP.values()}
NAMES.update({
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1218.011": "System Binary Proxy Execution: Rundll32",
    "T1036": "Masquerading",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1021.001": "Remote Services: Remote Desktop Protocol",
})


def _hhmm(ts):
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).strftime("%H:%M")
    except ValueError:
        return "00:00"


_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _node(entity, node_map, default):
    if node_map:
        if entity in node_map:
            return node_map[entity]
        for key, node in node_map.items():       # also allow "part of the name" keys
            if key and key in entity:
                return node
    if _IPV4.match(entity):                      # live LAN scan naming: host_192_168_0_101
        return "host_" + entity.replace(".", "_")
    return default if default is not None else entity


def to_threat_alerts(incidents, node_map=None, default_node=None, min_priority="medium",
                     threat_type_map=None, validate=True):
    """One ThreatAlert dict per incident at or above min_priority.

    node_map         entity (host/user/IP) -> node id in the twin. Not in the map: an IPv4 address
                     becomes host_<ip_with_underscores>; anything else uses default_node
                     (ask the twin owner for a safe one, e.g. the first non-firewall node),
                     then the entity text itself.
    threat_type_map  optional {our category: the twin's threat type name}.
    """
    floor = ORDER.index(min_priority)
    schema = None
    if validate:
        try:
            from shared.schemas import ThreatAlert as schema      # present inside the team repo
        except Exception:
            schema = None

    out = []
    for inc in incidents:
        if ORDER.index(inc.priority) < floor:
            continue
        ttype = (threat_type_map or {}).get(inc.category, inc.category)
        d = {
            "alert_id": f"ALT-{len(out) + 1:03d}",
            "timestamp": _hhmm(inc.start),
            "threat_type": ttype,
            "mitre_id": TWIN_MITRE.get(inc.mitre_id, inc.mitre_id),
            "mitre_name": NAMES.get(inc.mitre_id, inc.category),
            "confidence": round(float(max(a.confidence for a in inc.alerts)), 3),
            "severity": SEVERITY[inc.priority],
            "entry_node_id": _node(inc.entity, node_map, default_node),
        }
        if schema is not None:
            schema(**d)               # raises a clear error if the shape is wrong
        out.append(d)
    return out