"""
GEN SOC ANALYST - FastAPI Backend & Static Cyber Command Center Server
Single command launch: `python server.py`
"""

import io
import json
import os
import pandas as pd
import uvicorn
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.db import (
    get_alert_audit_log,
    get_alert_by_db_id,
    get_all_alerts_df,
    save_alert_feedback,
    save_scored_batch,
)
from src.ingest import validate_and_load_csv
from src.predict import (
    build_plain_english_explanation,
    get_checklist_for_category,
    load_model_and_metrics,
    predict_alerts,
)

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(PROJECT_ROOT, "models")
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
STATIC_DIR = os.path.join(PROJECT_ROOT, "static")
DB_PATH = os.path.join(DATA_DIR, "soc_triage.db")
SAMPLE_CSV = os.path.join(DATA_DIR, "sample_alerts.csv")

app = FastAPI(title="GEN SOC ANALYST", version="2.0.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

PIPELINE, METRICS = load_model_and_metrics(MODELS_DIR)


def _ensure_seeded():
    """Seed soc_triage.db with sample_alerts.csv on first launch if alerts table is empty."""
    existing = get_all_alerts_df(DB_PATH, limit=1)
    if existing.empty and os.path.exists(SAMPLE_CSV):
        df_in, errors, _ = validate_and_load_csv(SAMPLE_CSV)
        if not errors and df_in is not None:
            scored = predict_alerts(df_in, PIPELINE, METRICS)
            save_scored_batch(DB_PATH, scored, batch_name="sample_alerts")


_ensure_seeded()


class SimulateRequest(BaseModel):
    category: str = "InitialAccess"
    entity_type: str = "Ip"
    evidence_role: str = "Impacted"
    detector_id: int = 7
    alert_title: int = 6
    has_ip: bool = True
    ip_address: int = 27
    has_mitre: bool = True
    mitre_techniques: str = "T1078;T1110"
    hour: int = 14
    threshold: float = 0.60


class FeedbackRequest(BaseModel):
    alert_db_id: int
    action: str  # "Confirmed Threat" or "Dismissed"
    notes: str = ""


def _apply_live_threshold(df, threshold):
    """Apply live confidence threshold to classify Auto-Triage vs Manual Review."""
    rows = []
    for _, r in df.iterrows():
        conf = float(r["confidence"])
        prob_tp = float(r["prob_tp"])
        pred = str(r["predicted_grade"])
        manual_review = conf < threshold
        risk_score = round(prob_tp * 100.0, 1)

        if manual_review:
            status_bucket = "Manual Review"
        elif pred == "TruePositive":
            status_bucket = "Critical Threat"
        else:
            status_bucket = "Safe / False Alarm"

        rows.append({
            "alert_db_id": int(r["alert_db_id"]),
            "org_id": int(r["org_id"]),
            "incident_id": int(r["incident_id"]),
            "alert_id": str(r["alert_id"] or f"ALT-{r['alert_db_id']}"),
            "timestamp": str(r["timestamp"]),
            "category": str(r["category"]),
            "entity_type": str(r["entity_type"]),
            "evidence_role": str(r["evidence_role"]),
            "detector_id": int(r["detector_id"]),
            "mitre_techniques": str(r["mitre_techniques"] or ""),
            "predicted_grade": pred,
            "confidence": round(conf, 4),
            "risk_score": risk_score,
            "prob_tp": round(prob_tp, 4),
            "prob_bp": round(float(r["prob_bp"]), 4),
            "prob_fp": round(float(r["prob_fp"]), 4),
            "manual_review": manual_review,
            "triage_bucket": status_bucket,
            "analyst_action": str(r["analyst_action"] or ""),
        })
    # Sort highest risk first
    rows.sort(key=lambda x: (-x["risk_score"], -x["confidence"]))
    return rows


@app.get("/")
def serve_home():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/api/dashboard")
def get_dashboard(threshold: float = Query(0.60, ge=0.50, le=0.90)):
    df = get_all_alerts_df(DB_PATH, limit=500)
    alerts = _apply_live_threshold(df, threshold)

    total = len(alerts)
    critical = sum(1 for a in alerts if not a["manual_review"] and a["predicted_grade"] == "TruePositive")
    safe = sum(1 for a in alerts if not a["manual_review"] and a["predicted_grade"] in ("BenignPositive", "FalsePositive"))
    manual = sum(1 for a in alerts if a["manual_review"])

    # Breakdown for donut chart
    breakdown = {
        "Critical Threats": critical,
        "Manual Review": manual,
        "Benign Activity": sum(1 for a in alerts if not a["manual_review"] and a["predicted_grade"] == "BenignPositive"),
        "False Alarms": sum(1 for a in alerts if not a["manual_review"] and a["predicted_grade"] == "FalsePositive"),
    }

    # Risk score distribution (5 bins)
    bins = {"0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0}
    for a in alerts:
        s = a["risk_score"]
        if s <= 20:
            bins["0-20"] += 1
        elif s <= 40:
            bins["21-40"] += 1
        elif s <= 60:
            bins["41-60"] += 1
        elif s <= 80:
            bins["61-80"] += 1
        else:
            bins["81-100"] += 1

    # Top triggering detectors
    det_stats = {}
    for a in alerts:
        d = str(a["detector_id"])
        if d not in det_stats:
            det_stats[d] = {"detector_id": d, "count": 0, "max_risk": 0.0, "critical_count": 0}
        det_stats[d]["count"] += 1
        det_stats[d]["max_risk"] = max(det_stats[d]["max_risk"], a["risk_score"])
        if a["predicted_grade"] == "TruePositive":
            det_stats[d]["critical_count"] += 1

    top_detectors = sorted(det_stats.values(), key=lambda x: (-x["count"], -x["max_risk"]))[:7]

    return {
        "threshold": threshold,
        "kpis": {
            "total": total,
            "critical": critical,
            "safe": safe,
            "manual_review": manual,
        },
        "breakdown": breakdown,
        "risk_bins": bins,
        "top_detectors": top_detectors,
        "alerts": alerts,
    }


@app.post("/api/analyze-csv")
async def analyze_csv(file: UploadFile = File(...)):
    content = await file.read()
    df_in, errors, warnings = validate_and_load_csv(io.BytesIO(content))
    if errors:
        raise HTTPException(status_code=400, detail="; ".join(errors))

    scored = predict_alerts(df_in, PIPELINE, METRICS)
    save_scored_batch(DB_PATH, scored, batch_name=file.filename or "uploaded_csv")
    return {
        "message": f"Analyzed and saved {len(scored):,} alerts from {file.filename}.",
        "count": int(len(scored)),
        "warnings": warnings,
    }


@app.post("/api/load-sample")
def load_sample():
    if not os.path.exists(SAMPLE_CSV):
        raise HTTPException(status_code=404, detail="sample_alerts.csv not found in data/")
    df_in, errors, _ = validate_and_load_csv(SAMPLE_CSV)
    if errors:
        raise HTTPException(status_code=400, detail="; ".join(errors))
    scored = predict_alerts(df_in, PIPELINE, METRICS)
    save_scored_batch(DB_PATH, scored, batch_name="sample_alerts")
    return {"message": f"Loaded and scored {len(scored):,} sample alerts.", "count": int(len(scored))}


@app.get("/api/export-csv")
def export_csv(threshold: float = Query(0.60, ge=0.50, le=0.90)):
    df = get_all_alerts_df(DB_PATH, limit=500)
    alerts = _apply_live_threshold(df, threshold)
    export_df = pd.DataFrame(alerts)
    stream = io.StringIO()
    export_df.to_csv(stream, index=False)
    return StreamingResponse(
        iter([stream.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=gen_soc_triaged_report.csv"},
    )


@app.get("/api/alert/{alert_db_id}/explain")
def explain_alert(alert_db_id: int, threshold: float = Query(0.60, ge=0.50, le=0.90)):
    row = get_alert_by_db_id(DB_PATH, alert_db_id)
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found.")

    raw_df = pd.DataFrame([json.loads(row["raw_json"])])
    exp = build_plain_english_explanation(
        raw_df,
        PIPELINE,
        row["predicted_grade"],
        float(row["confidence"]),
        float(row["prob_tp"]),
    )
    conf = float(row["confidence"])
    return {
        "alert_db_id": alert_db_id,
        "alert_id": row["alert_id"] or f"ALT-{alert_db_id}",
        "incident_id": row["incident_id"],
        "org_id": row["org_id"],
        "timestamp": row["timestamp"],
        "category": row["category"],
        "entity_type": row["entity_type"],
        "evidence_role": row["evidence_role"],
        "detector_id": row["detector_id"],
        "predicted_grade": row["predicted_grade"],
        "confidence": round(conf, 4),
        "manual_review": conf < threshold,
        "prob_tp": round(float(row["prob_tp"]), 4),
        "prob_bp": round(float(row["prob_bp"]), 4),
        "prob_fp": round(float(row["prob_fp"]), 4),
        "checklist": get_checklist_for_category(row["category"]),
        "explanation": exp,
    }


@app.post("/api/simulate")
def simulate_alert(req: SimulateRequest):
    feat_eng = PIPELINE.named_steps["preprocessor"].named_steps["features"]
    sentinels = feat_eng.sentinels_

    row = {
        "OrgId": 0,
        "IncidentId": 99999,
        "Timestamp": f"2026-12-26T{int(req.hour):02d}:30:00.000Z",
        "Category": req.category,
        "EntityType": req.entity_type,
        "EvidenceRole": req.evidence_role,
        "DetectorId": int(req.detector_id),
        "AlertTitle": int(req.alert_title),
        "OSFamily": 5,
        "OSVersion": 66,
        "CountryCode": 242,
        "MitreTechniques": req.mitre_techniques.strip() if req.has_mitre and req.mitre_techniques.strip() else None,
        "IpAddress": int(req.ip_address) if req.has_ip else sentinels.get("IpAddress", 360606),
    }
    # Fill remaining entity columns with learned sentinels (no invented signals)
    for col, s_val in sentinels.items():
        if col not in row:
            row[col] = s_val

    sim_df = pd.DataFrame([row])
    scored = predict_alerts(sim_df, PIPELINE, METRICS).iloc[0]
    conf = float(scored["Confidence"])
    prob_tp = float(scored["Prob_TruePositive"])
    pred = str(scored["PredictedGrade"])
    manual_review = conf < req.threshold

    exp = build_plain_english_explanation(sim_df, PIPELINE, pred, conf, prob_tp)
    return {
        "predicted_grade": pred,
        "confidence": round(conf, 4),
        "risk_score": round(prob_tp * 100.0, 1),
        "manual_review": manual_review,
        "prob_tp": round(prob_tp, 4),
        "prob_bp": round(float(scored["Prob_BenignPositive"]), 4),
        "prob_fp": round(float(scored["Prob_FalsePositive"]), 4),
        "explanation": exp,
    }


@app.post("/api/feedback")
def submit_feedback(req: FeedbackRequest):
    if req.action not in ("Confirmed Threat", "Dismissed"):
        raise HTTPException(status_code=400, detail="Action must be 'Confirmed Threat' or 'Dismissed'.")
    res = save_alert_feedback(DB_PATH, req.alert_db_id, req.action, req.notes)
    return {"status": "saved", **res}


@app.get("/api/audit-log")
def audit_log(action: str = Query("All"), search: str = Query("")):
    df = get_alert_audit_log(DB_PATH, action_filter=action, search=search)
    return {"records": df.to_dict(orient="records")}


if __name__ == "__main__":
    print("GEN SOC ANALYST // Command Center starting at http://127.0.0.1:8000")
    uvicorn.run(app, host="127.0.0.1", port=8000)
