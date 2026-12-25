# CyberTwinGuard 2.0 - detection module

The part of the project that **finds threats** and hands them to the digital twin,
the Copilot and the dashboard as one common list of incidents.

## What is in here

| File | What it does |
|---|---|
| `detect.py` | **The entry point.** Common `Alert` format, MITRE table, detector plug-ins, incidents and priority, `detect()` function |
| `contracts.py` | **Contract 1 (ML Engine -> Digital Twin):** `to_threat_alerts(incidents, node_map=...)` turns incidents into `ThreatAlert` dicts |
| `host_rules.py` | Hand-written Sysmon rules for credential dumping (MITRE T1003.001) |
| `sigma_rules.py` | Engine that runs community Sigma rules on Sysmon events |
| `train_*.py`, `cert_cv.py`, `ids2017_*.py` | Training and evaluation scripts for the models |
| `anomaly_*.py` | Anomaly detectors (Isolation Forest, autoencoder) |
| `prompt_injection_v2.py` | Detector for instructions hidden in log text |
| `models/` | Saved models (`.pkl`) |
| `reports/` | Result tables and plots |

## Detectors and what they look at

| Detector | Input | Finds |
|---|---|---|
| IDS2017 model (XGBoost) | network flow features | DoS/DDoS, brute force, recon, botnet, ... |
| CERT model (XGBoost) | one row per user per day | insider threats |
| Host rules + Sigma | Sysmon events | credential dumping, scheduled tasks, PowerShell tricks, ... |
| Prompt-injection model | text from logs | instructions aimed at the AI Copilot |
| Anomaly detectors | network flows | "unusual" traffic (weak hint, low priority) |

## The common alert format (for the twin, Copilot and dashboard)

Every detector returns `Alert` objects (see `detect.py`):

`source, category, severity (low/medium/high), timestamp, entity (host/user/IP), reason,
confidence (0-1), mitre_id, mitre_name, tactic, mitre_confidence (direct/inferred/none),
rule_id, evidence, top_reasons`

`top_reasons` is **empty on purpose**: the SHAP work fills it.

`detect(inputs, detectors)` merges alerts about the same entity close in time into
`Incident`s, ranked by priority (more independent signals = higher priority; a lone
anomaly never goes above "low"). Each `Incident` has `.priority`, `.category`, `.mitre_id`,
`.techniques`, `.sources`, `.alerts`.

## Quick start (replay on saved logs)

```
pip install -r requirements.txt

# host rules + Sigma on Sysmon logs
python detect.py --sysmon-dir <folder with *sysmon*.log> --sigma <sigma>/rules/windows/process_creation

# CERT insider detector on the cached user-day table
python detect.py --cert-cache cache/cert42_userdays.pkl
```

## Data is NOT in this repo

Datasets are large and have their own terms. Download them yourself and check each licence:
CIC-IDS2017, CIC-IoT2023, CERT r4.2 insider threat (KiltHub), deepset/prompt-injections,
Splunk attack_data, SigmaHQ/sigma. Put them under `dataset/` (ignored by git).
Sigma rules are under the Detection Rule License 1.1: keep the author credit.

## Known limits (please keep these in mind)

- IDS2017: random-split results are flattering. Honest time-ordered macro F1 is about 0.83;
  attack types unseen in training are mostly missed.
- CERT data is synthetic. The cross-validation PR-AUC is about 0.91 (unseen users). Replay results are optimistic.
- Host rules were written after looking at the same logs they are tested on.
- Priority numbers and the "severity" cut-offs are placeholders until calibrated on normal traffic.
- Everything so far runs on saved logs ("replay"). Live capture comes next.

## Status / to do

- [x] IDS2017, CERT, prompt-injection, anomaly models; host rules; Sigma loader; `detect()`
- [x] IDS2017, prompt-injection and anomaly models connected to `detect()` (`python test_static_all.py`)
- [x] Contract 1 adapter (`contracts.py`): incidents -> `ThreatAlert` dicts for the Digital Twin
- [ ] Contract 1 details to confirm with the twin owner: `entry_node_id` list, `threat_type` names, `CRITICAL` severity
- [ ] SHAP -> fill `top_reasons`; probability calibration
- [ ] Live lab: normal-traffic baseline, capture, SSH brute-force rule