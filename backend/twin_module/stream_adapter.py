import csv
import io
from typing import Callable, Optional
from shared.utils import slugify_id

USE_CLARICE_MODEL = False

DATASET_LABEL_TO_MITRE = {
    "FTP-PATATOR": ("Brute Force", "T1110", "Brute Force", "HIGH"),
    "SSH-PATATOR": ("Brute Force", "T1110", "Brute Force", "HIGH"),
    "BRUTE FORCE": ("Brute Force", "T1110", "Brute Force", "HIGH"),
    "PORTSCAN": ("Network Service Discovery", "T1046", "Network Service Discovery", "MEDIUM"),
    "DOS HULK": ("Network Denial of Service", "T1498", "Network Denial of Service", "HIGH"),
    "DDOS": ("Network Denial of Service", "T1498", "Network Denial of Service", "CRITICAL"),
    "WEB ATTACK": ("Exploit Public-Facing Application", "T1190", "Exploit Public-Facing Application", "CRITICAL"),
    "INFILTRATION": ("Exfiltration Over C2 Channel", "T1041", "Exfiltration Over C2 Channel", "CRITICAL"),
    "EXPLOITS": ("Exploitation for Client Execution", "T1203", "Exploitation for Client Execution", "CRITICAL"),
    "BACKDOORS": ("Remote Services Lateral Movement", "T1021", "Remote Services", "CRITICAL"),
}


def parse_traffic_csv(csv_text: str) -> list[dict]:
    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    normalized_rows = []

    for idx, raw_row in enumerate(reader, start=1):
        row = {k.strip(): v.strip() for k, v in raw_row.items() if k}

        src_ip = row.get("src_ip") or row.get("Source IP") or row.get("Src IP") or ""
        dst_ip = row.get("dst_ip") or row.get("Destination IP") or row.get("Dst IP") or ""
        port_raw = row.get("dst_port") or row.get("Destination Port") or row.get("Dst Port") or "443"
        proto_raw = row.get("protocol") or row.get("Protocol") or "TCP"
        label = row.get("label") or row.get("Label") or "BENIGN"

        proto_map = {"6": "TCP", "17": "UDP", "1": "ICMP"}
        protocol = proto_map.get(proto_raw, proto_raw).upper()

        if src_ip and dst_ip:
            normalized_rows.append(
                {
                    "row_num": idx,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": int(float(port_raw)),
                    "protocol": protocol,
                    "label": label,
                    "raw_features": row,
                }
            )

    return normalized_rows


def classify_flow_row(
    flow_row: dict,
    ml_predict_fn: Optional[Callable[[dict], dict]] = None,
) -> Optional[dict]:
    if USE_CLARICE_MODEL and ml_predict_fn is not None:
        return ml_predict_fn(flow_row["raw_features"])

    raw_label = flow_row["label"].upper()
    if raw_label in ("BENIGN", "NORMAL", "0", ""):
        return None

    matched = ("Cyber Threat Anomaly", "T1071", "Application Layer Protocol", "HIGH")
    for key, meta in DATASET_LABEL_TO_MITRE.items():
        if key in raw_label:
            matched = meta
            break

    threat_type, mitre_id, mitre_name, severity = matched
    return {
        "alert_id": f"ALT-STREAM-{flow_row['row_num']}",
        "timestamp": "09:00",
        "threat_type": threat_type,
        "mitre_id": mitre_id,
        "mitre_name": mitre_name,
        "confidence": 0.94,
        "severity": severity,
        "entry_node_id": slugify_id(f"host_{flow_row['dst_ip']}"),
    }