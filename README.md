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
| **Clarice** | AI/ML Threat Detection, MITRE Mapper & Ollama Llama 3 Copilot | `backend/ml_module/`, `ml_notebooks/` | `feat/ml-copilot` |
| **Hussain** | Digital Twin Graph Builder, Twin Activation & BFS Propagation Engine | `backend/twin_module/`, `backend/data/topologies/` | `feat/twin-propagation` |
| **Ananya** | Business Impact (CFO Mode), Mitigation Recommender, What-If Engine| `backend/impact_module/` | `feat/whatif-report` |
| **Prinson** | PDF report generation, PyVis & CCTV Replay, Documentation| `backend/main.py`, `backend/database.py`, `frontend/` | `feat/ui-replay-db` |

---

## 3. Repository Structure

```text
CyberTwinGuard-2.0/
├── shared/ #common for all
│   ├── __init__.py
│   ├── schemas.py
│   ├── utils.py
│   └── mock_data/
│       ├── sample_company.json
│       ├── sample_alert.json
│       ├── mock_bruteforce.json
│       ├── mock_ransomware.json
│       ├── mock_sqli_exfil.json
│       ├── mock_blocked_attack.json
│       ├── sample_simulation.json
│       └── sample_whatif.json
├── backend/
│   ├── __init__.py
│   ├── main.py
│   ├── config.py
│   ├── database.py
│   ├── routers/
│   │   ├── __init__.py
│   │   ├── auth_router.py
│   │   ├── company_router.py
│   │   ├── detection_router.py
│   │   ├── simulation_router.py
│   │   ├── whatif_router.py
│   │   ├── copilot_router.py
│   │   └── report_router.py
│   ├── ml_module/ #Clarice
│   │   ├── __init__.py
│   │   ├── detector.py
│   │   ├── log_adapter.py
│   │   ├── mitre_mapper.py
│   │   ├── copilot_llm.py
│   │   ├── mitre_mapping.json
│   │   └── saved_models/
│   │       ├── xgb_model.pkl
│   │       ├── iso_model.pkl
│   │       ├── scaler.pkl
│   │       └── label_encoder.pkl
│   ├── twin_module/ #Hussain
│   │   ├── __init__.py
│   │   ├── config.py
│   │   ├── graph_builder.py
│   │   ├── activator.py
│   │   ├── attack_rules.py
│   │   ├── propagator.py
│   │   └── twin_service.py
│   ├── impact_module/ #Ananya & prinson
│   │   ├── __init__.py
│   │   ├── asset_valuations.json
│   │   ├── cfo_calculator.py
│   │   ├── recommender.py
│   │   ├── whatif_engine.py
│   │   └── pdf_reporter.py
│   └── data/
│       ├── topologies/
│       │   ├── fincorp_enterprise.json
│       │   ├── medicare_hospital.json
│       │   └── shopkart_ecommerce.json
│       └── demo_logs/
│           ├── demo_bruteforce_logs.csv
│           ├── demo_ransomware_logs.csv
│           ├── demo_exfiltration_logs.csv
│           └── demo_normal_logs.csv
├── ml_notebooks/
│   ├── 01_data_preprocessing.ipynb
│   ├── 02_train_xgboost_isoforest.ipynb
│   ├── 03_model_benchmarking.ipynb
│   └── generate_demo_logs.py
├── frontend/
│   ├── __init__.py
│   ├── app.py
│   ├── assets/
│   │   └── styles.css
│   ├── utils/
│   │   ├── __init__.py
│   │   ├── api_client.py
│   │   ├── session_manager.py
│   │   ├── pyvis_renderer.py
│   │   └── plotly_charts.py
│   └── pages/ 
│       ├── 01_login.py
│       ├── 02_dashboard.py
│       ├── 03_company_builder.py
│       ├── 04_digital_twin.py
│       ├── 05_threat_detection.py
│       ├── 06_attack_simulation.py
│       ├── 07_ai_copilot.py
│       ├── 08_what_if_analysis.py
│       ├── 09_attack_replay.py
│       └── 10_reports.py
├── tests/
│   ├── __init__.py
│   ├── test_twin_engine.py
│   ├── test_dynamic_topologies.py
│   ├── test_ml_detector.py
│   ├── test_whatif_impact.py
│   └── test_end_to_end_pipeline.py
├── twin_playground.py
├── pytest.ini
├── requirements.txt
├── requirements_twin.txt
├── .gitignore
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
