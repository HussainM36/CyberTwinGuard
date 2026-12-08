# CyberTwinGuard 2.0
**AI-Powered Cyber Digital Twin & Security Copilot Platform**  
*Predict, Simulate, Explain, and Mitigate Cyber Attacks Before Real-World Damage Occurs.*

---

## 1. System Pipeline Overview
CyberTwinGuard 2.0 operates as a closed-loop, 12-module security intelligence pipeline:
1. **Logs Input & Threat Detection (XGBoost + Isolation Forest):** Classifies network/system/auth logs and assigns confidence scores.
2. **MITRE ATT&CK Mapping:** Enriches detected threats with MITRE Technique IDs (e.g., `T1110`, `T1021`, `T1041`, `T1486`).
3. **Digital Twin Builder & Activation (NetworkX):** Models the enterprise network as a directed graph and activates the breach entry node.
4. **Attack Simulation & Animation (Weighted BFS + PyVis):** Simulates hop-by-hop lateral movement (`SAFE` Green → `AT_RISK` Orange → `COMPROMISED` Red).
5. **Business Impact & AI CFO Mode:** Quantifies downtime, impacted customers, and financial loss in ₹.
6. **AI Security Copilot (Ollama + Llama 3):** Generates plain-English incident narratives and answers analyst Q&A locally.
7. **What-If Analysis & Mitigation Recommender:** Clones the Digital Twin, applies patches/MFA/isolation, and re-simulates to prove risk reduction.
8. **Cyber CCTV Replay & PDF Reports:** Provides step-by-step timeline playback and downloadable executive PDF incident reports.

---

## 2. Team Ownership & Git Branching Strategy

Every member works on an isolated feature branch and merges into `dev` every Sunday. **Never push directly to `main`.**

| Member | Role & Owned Modules | Owned Directories | Git Branch |
| :--- | :--- | :--- | :--- |
| **Member 1** | AI/ML Threat Detection, MITRE Mapper & Ollama Llama 3 Copilot | `backend/ml_module/`, `ml_notebooks/` | `feat/ml-copilot` |
| **Member 2 (Hussain)** | Digital Twin Graph Builder, Twin Activation & BFS Propagation Engine | `backend/twin_module/`, `backend/data/topologies/` | `feat/twin-propagation` |
| **Member 3** | Business Impact (CFO Mode), Mitigation Recommender, What-If Engine & PDF Report | `backend/impact_module/` | `feat/whatif-report` |
| **Member 4** | FastAPI Endpoints, MongoDB Persistence, Streamlit UI (10 Pages), PyVis & CCTV Replay | `backend/main.py`, `backend/database.py`, `frontend/` | `feat/ui-replay-db` |

---

## 3. Repository Structure

```text
CyberTwinGuard-2.0/
├── shared/
│   ├── schemas.py               # [LOCKED] Master Pydantic contracts (Do not edit without team sync)
│   ├── utils.py                 # Unified slugify_id() helper
│   └── mock_data/               # Sample JSON payloads for offline parallel development
├── backend/
│   ├── data/
│   │   └── topologies/          # Preset enterprise networks (fincorp_enterprise, medicare_hospital)
│   ├── twin_module/             # [COMPLETE] Digital Twin activation & weighted BFS propagation
│   │   ├── config.py
│   │   ├── graph_builder.py
│   │   ├── activator.py
│   │   ├── attack_rules.py
│   │   ├── propagator.py
│   │   └── twin_service.py      # Public entry points for Member 3 & Member 4
│   ├── ml_module/               # Member 1 workspace
│   └── impact_module/           # Member 3 workspace
├── frontend/                    # Member 4 workspace
├── tests/                       # Automated pytest suite
├── twin_playground.py           # Standalone Streamlit visual sandbox for Digital Twin testing
├── pytest.ini
├── requirements_twin.txt
└── README.md
```

---

## 4. Quick Start & Local Setup

### A. Clone & Set Up Virtual Environment
```bash
git clone [https://github.com/HussainM36/CyberTwinGuard-2.0.git](https://github.com/HussainM36/CyberTwinGuard-2.0.git)
cd CyberTwinGuard-2.0

python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# Linux / macOS:
source venv/bin/activate

pip install -r requirements_twin.txt
```

### B. Verify Digital Twin Engine (Automated Tests)
```bash
pytest -v
```

### C. Launch Interactive Visual Sandbox
```bash
streamlit run twin_playground.py
```

---

## 5. Integration Contracts (How Modules Connect)

All modules communicate strictly through the Pydantic schemas defined in `shared/schemas.py`.

### Contract 1: Member 1 (ML Engine) → Member 2 (Digital Twin)
Member 1's detector/MITRE mapper must output a dictionary matching `ThreatAlert`:
```json
{
  "alert_id": "ALT-001",
  "timestamp": "09:00",
  "threat_type": "Brute Force",
  "mitre_id": "T1110",
  "mitre_name": "Brute Force",
  "confidence": 0.95,
  "severity": "HIGH",
  "entry_node_id": "employee_pc_1"
}
```

### Contract 2: Calling the Digital Twin Engine (For Member 3 & Member 4)
Do not import internal graph files directly. Always call the facade functions in `backend/twin_module/twin_service.py`:

```python
from backend.twin_module.twin_service import (
    list_preset_topologies,
    load_preset_topology,
    run_twin_simulation,
    resimulate_with_mitigations,
)

# 1. Run baseline simulation (Member 4 FastAPI /simulate/run)
sim_result = run_twin_simulation(
    company_input="fincorp_enterprise",  # or custom CompanyGraph dict from Company Builder
    alert_input=threat_alert_dict,
    start_time="09:00",
)

# 2. Run What-If re-simulation after applying fixes (Member 3 What-If Engine)
after_result = resimulate_with_mitigations(
    company_input=company_dict,
    alert_input=threat_alert_dict,
    mitigations=[
        {"node_id": "finance_server", "action": "PATCH"},
        {"node_id": "finance_server", "action": "ENABLE_MFA"},
    ],
)
```
Supported mitigation actions: `"PATCH"`, `"ENABLE_MFA"`, `"ENABLE_EDR"`, `"ISOLATE"`.

---

## 6. Five Golden Rules to Prevent Integration Bugs
1. **Always Normalize IDs:** Pass all device/node names through `shared.utils.slugify_id()` (`"Finance Server"` → `"finance_server"`).
2. **Keep `backend/` Framework-Free:** Never import `streamlit` inside `backend/`. Backend functions must accept and return pure Python dicts or Pydantic models.
3. **Use `graph_snapshot` for Animations:** Member 4 should render `step["graph_snapshot"]` from `timeline_steps` directly in PyVis rather than recalculating node colors in the UI.
4. **Strip MongoDB `_id`:** Always project `{"_id": 0}` in PyMongo queries so FastAPI never throws `ObjectId` JSON serialization errors.
5. **Run `pytest -v` Before Merging:** Every pull request into `dev` must pass all existing tests.