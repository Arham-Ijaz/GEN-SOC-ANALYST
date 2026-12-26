#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] python3 was not found on PATH. Install Python 3.10+ and try again."
    exit 1
fi

if [ ! -f "data/GUIDE_Train.csv" ]; then
    echo "[ERROR] Missing dataset: data/GUIDE_Train.csv was not found."
    echo "Place GUIDE_Train.csv and GUIDE_Test.csv inside the data/ folder and try again."
    exit 1
fi

echo "[GEN SOC ANALYST] Checking virtual environment..."
if [ ! -d ".venv" ]; then
    python3 -m venv .venv
fi

source .venv/bin/activate
pip install -r requirements.txt

if [ ! -f "models/soc_pipeline.joblib" ]; then
    echo "[GEN SOC ANALYST] No saved model found. Running training pipeline..."
    python src/train.py
fi

echo "[GEN SOC ANALYST] Launching Cyber Command Center at http://127.0.0.1:8000 ..."
python server.py
