# GEN SOC ANALYST

**GEN SOC ANALYST** is an offline L1 SOC (Security Operations Center) Command Center supporting both **real raw security logs** (SSH/Syslog, Nginx/Apache, Firewall KV, Windows/Sysmon JSON) and **Microsoft GUIDE alert CSVs**.

---

## Core Workflow
`Paste Raw Logs / Upload File` → `IOC Extraction & MITRE / ML Scoring` → `Prioritised Incident Queue (SQLite)` → `Case Investigation & Blast Radius` → `Analyst Decision & L2 Brief` → `Reports & Feedback Export`

---

## Key Features
- **Live Raw Log Engine (`src/raw_log_engine.py`)**: Auto-detects JSON, SSH/Syslog, Web Access, Firewall KV, and generic logs; extracts IOCs (Public vs Private IPv4, URLs, hashes, ports, users, hosts); maps MITRE ATT&CK techniques; and correlates IP bursts into Incidents.
- **GUIDE ML Pipeline (`src/preprocess.py`, `src/train.py`, `src/predict.py`)**: Full-file sampling + incident-grouped chronological split (`0` incident overlap) + tuned `HistGradientBoostingClassifier` + `Needs Review` confidence gate (`0.60`) + local `Delta P` feature contributions.
- **Strict CSV Validation (`src/ingest.py`)**: Rejects missing/corrupted required columns with clear errors; never invents fake values.
- **SQLite Persistence & Blast Radius (`src/db.py`)**: Persists both `RAW_LOG` and `GUIDE_ML` incidents (`New`, `In Progress`, `Escalated`, `Closed`), analyst verdicts, notes, audit history, and cross-incident IOC blast-radius matches in `data/soc_triage.db`.
- **Offline Cyber Console (`app.py`)**: Deep-obsidian dark SOC UI with raw log terminal viewer, L1 checklists, 1-click L2 Escalation Brief generator, and zero external network dependencies.

---

## Folder Structure
```text
Data Science project/
├── data/
│   ├── GUIDE_Train.csv
│   ├── GUIDE_Test.csv
│   ├── GUIDE_Test_Queue_Rankings.csv
│   ├── sample_alerts.csv          # 120-row multi-incident GUIDE demo
│   └── soc_triage.db              # SQLite DB created at runtime
├── src/
│   ├── __init__.py
│   ├── raw_log_engine.py          # Raw log parser, IOC extractor & MITRE rules
│   ├── ingest.py                  # GUIDE CSV schema & type validation
│   ├── db.py                      # SQLite persistence & IOC blast radius
│   ├── preprocess.py              # Full-file sampling, incident-grouped split & features
│   ├── train.py                   # Model comparison, validation tuning & thresholds
│   └── predict.py                 # ML inference, Needs-Review gate & Delta-P reasons
├── models/
│   ├── soc_pipeline.joblib        # Unified preprocessing + best classifier
│   ├── metrics.json               # Before/after metrics, thresholds & test results
│   └── eda/                       # Training split EDA charts
├── tests/
│   └── test_soc.py                # Unit tests for raw logs, ingest, ML & SQLite
├── app.py                         # Offline cyber SOC console (Streamlit)
├── requirements.txt               # Pinned dependencies
├── run.bat                        # One-click runner (Windows)
├── run.sh                         # One-click runner (Linux/macOS)
├── README.md
└── INFO.md                        # Hinglish technical & viva guide
```

---

## Setup & One-Click Run
- **Windows**: `run.bat`
- **Linux / macOS**: `chmod +x run.sh && ./run.sh`
- **Tests**: `python -m unittest discover -s tests -v`
