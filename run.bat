@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python was not found on PATH. Install Python 3.10+ and try again.
    pause
    exit /b 1
)

if not exist "data\GUIDE_Train.csv" (
    echo [ERROR] Missing dataset: data\GUIDE_Train.csv was not found.
    echo Place GUIDE_Train.csv and GUIDE_Test.csv inside the data\ folder and try again.
    pause
    exit /b 1
)

echo [GEN SOC ANALYST] Checking virtual environment...
if not exist ".venv\Scripts\python.exe" (
    python -m venv .venv
)

call ".venv\Scripts\activate.bat"
pip install -r requirements.txt

if not exist "models\soc_pipeline.joblib" (
    echo [GEN SOC ANALYST] No saved model found. Running training pipeline...
    python src\train.py
    if errorlevel 1 (
        echo [ERROR] Model training failed.
        pause
        exit /b 1
    )
)

echo [GEN SOC ANALYST] Launching Cyber Command Center at http://127.0.0.1:8000 ...
start "" http://127.0.0.1:8000
python server.py
