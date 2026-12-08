from typing import List, Dict, Optional
from pydantic import BaseModel, Field

class NetworkNode(BaseModel):
    id: str
    label: str
    type: str  # "firewall" | "endpoint" | "server" | "database"
    tier: int  # 1 (Perimeter) -> 2 (User) -> 3 (App/Server) -> 4 (Crown Jewel DB)
    criticality: str  # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    is_patched: bool = False
    mfa_enabled: bool = False
    edr_active: bool = False
    vulnerability_score: float = Field(ge=0.0, le=1.0, default=0.5)
    open_ports: List[int] = []
    # Financial attributes passed through untouched for Member 3:
    hourly_loss: float = 0.0
    customers_impacted: int = 0

class NetworkEdge(BaseModel):
    source: str
    target: str
    protocol: str  # "HTTPS" | "SMB" | "RDP" | "SSH" | "SQL"
    port: int
    firewall_filtered: bool = False

class CompanyGraph(BaseModel):
    company_id: str
    company_name: str
    nodes: List[NetworkNode]
    edges: List[NetworkEdge]

class ThreatAlert(BaseModel):
    alert_id: str
    timestamp: str
    threat_type: str       # e.g., "Brute Force", "Ransomware", "Data Exfiltration"
    mitre_id: str          # e.g., "T1110"
    mitre_name: str        # e.g., "Brute Force"
    confidence: float      # e.g., 0.95
    severity: str          # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
    entry_node_id: str     # e.g., "employee_pc_1"

class TimelineStep(BaseModel):
    step: int
    time: str
    node_id: str
    node_label: str
    status: str            # "SAFE" | "AT_RISK" | "COMPROMISED"
    color: str             # "#00CC96" | "#FFA500" | "#FF4B4B"
    action: str
    mitre_technique: str
    spread_probability: float
    graph_snapshot: Dict[str, Dict[str, str]]  # {node_id: {"status": ..., "color": ...}}

class SimulationResult(BaseModel):
    sim_id: str
    company_id: str
    alert: ThreatAlert
    total_affected: int
    threat_score: int
    compromised_nodes: List[str]
    at_risk_nodes: List[str]
    attack_paths: List[str] = []
    node_risk_map: Dict[str, str]
    timeline_steps: List[TimelineStep]