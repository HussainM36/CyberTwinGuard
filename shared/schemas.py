from typing import List, Dict, Optional
from pydantic import BaseModel, Field


class NetworkNode(BaseModel):
    id: str
    label: str
    type: str
    tier: int
    criticality: str
    is_patched: bool = False
    mfa_enabled: bool = False
    edr_active: bool = False
    vulnerability_score: float = Field(ge=0.0, le=1.0, default=0.5)
    open_ports: List[int] = []
    hourly_loss: float = 0.0
    customers_impacted: int = 0


class NetworkEdge(BaseModel):
    source: str
    target: str
    protocol: str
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
    threat_type: str
    mitre_id: str
    mitre_name: str
    confidence: float
    severity: str
    entry_node_id: str


class TimelineStep(BaseModel):
    step: int
    time: str
    source_node_id: Optional[str] = None
    node_id: str
    node_label: str
    status: str
    color: str
    action: str
    mitre_technique: str
    spread_probability: float
    graph_snapshot: Dict[str, Dict[str, str]]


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