"""
Unit tests for GEN SOC ANALYST:
1. CSV import validation (valid, missing required columns, empty CSV)
2. GUIDE ML prediction, 'Needs Review' gating & local feature attribution
3. Raw log parsing, IOC extraction, MITRE mapping & burst correlation
4. SQLite persistence (GUIDE + raw logs, analyst decision history, feedback export, blast radius)
"""

import io
import os
import tempfile
import unittest

from src.db import (
    export_feedback_df,
    find_ioc_blast_radius,
    get_decision_history,
    get_incident_alerts_df,
    get_incidents_df,
    save_analyst_decision,
    save_scored_batch,
)
from src.ingest import validate_and_load_csv
from src.predict import explain_single_alert, load_model_and_metrics, predict_alerts
from src.raw_log_engine import DEMO_RAW_LOG_SCENARIOS, analyze_raw_logs

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_CSV = os.path.join(PROJECT_ROOT, "data", "sample_alerts.csv")
MODELS_DIR = os.path.join(PROJECT_ROOT, "models")


class TestGenSocAnalyst(unittest.TestCase):
    def test_ingest_missing_columns_fails(self):
        bad_csv = io.StringIO("Timestamp,Category\n2024-06-04T10:00:00Z,InitialAccess\n")
        df, errors, _ = validate_and_load_csv(bad_csv)
        self.assertIsNone(df)
        self.assertTrue(any("Missing required column" in e for e in errors))

    def test_ingest_empty_csv_fails(self):
        empty_csv = io.StringIO("OrgId,IncidentId,Timestamp,Category,EntityType,EvidenceRole,DetectorId,AlertTitle,OSFamily\n")
        df, errors, _ = validate_and_load_csv(empty_csv)
        self.assertIsNone(df)
        self.assertTrue(len(errors) > 0)

    def test_raw_log_engine_ioc_mitre_and_burst(self):
        raw = DEMO_RAW_LOG_SCENARIOS["SSH Brute-Force + Web Scanner"]
        df = analyze_raw_logs(raw, source_name="test_raw")
        self.assertEqual(len(df), 6)
        self.assertIn("RAW_LOG", set(df["SourceType"]))
        # 4 failed SSH logins from 185.220.101.42 should trigger burst + High priority
        ssh_rows = df[df["CorrelationKey"] == "185.220.101.42"]
        self.assertEqual(len(ssh_rows), 4)
        self.assertTrue(all(ssh_rows["Priority"] == "High"))
        self.assertTrue(any("T1110" in m for m in ssh_rows["MitreTechniques"]))

        # PowerShell encoded command should map to T1059.001
        ps_df = analyze_raw_logs(DEMO_RAW_LOG_SCENARIOS["Encoded PowerShell + C2 Port"])
        self.assertTrue(any("T1059.001" in m for m in ps_df["MitreTechniques"]))

    def test_ingest_valid_sample_and_predict(self):
        if not os.path.exists(SAMPLE_CSV):
            self.skipTest("sample_alerts.csv not present yet")
        df, errors, _ = validate_and_load_csv(SAMPLE_CSV)
        self.assertEqual(errors, [])
        self.assertGreater(len(df), 0)

        pipeline, metrics = load_model_and_metrics(MODELS_DIR)
        scored = predict_alerts(df.head(10), pipeline, metrics)
        self.assertIn("PredictedGrade", scored.columns)
        self.assertIn("NeedsReview", scored.columns)

        thresh = metrics.get("confidence_threshold", 0.60)
        for _, row in scored.iterrows():
            if row["Confidence"] < thresh:
                self.assertTrue(bool(row["NeedsReview"]))
                self.assertEqual(row["Priority"], "Needs Review")

        contribs = explain_single_alert(df.head(1), pipeline, scored["PredictedGrade"].iloc[0])
        self.assertIsInstance(contribs, list)

    def test_sqlite_raw_and_blast_radius(self):
        raw_df = analyze_raw_logs(DEMO_RAW_LOG_SCENARIOS["Encoded PowerShell + C2 Port"], source_name="test_ps")
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test_soc.db")
            save_scored_batch(db_path, raw_df, batch_name="raw_batch")

            incidents = get_incidents_df(db_path)
            self.assertGreater(len(incidents), 0)
            self.assertIn("RAW_LOG", set(incidents["source_type"]))

            oid = int(incidents.iloc[0]["org_id"])
            iid = int(incidents.iloc[0]["incident_id"])
            alerts = get_incident_alerts_df(db_path, oid, iid)
            self.assertGreater(len(alerts), 0)

            save_analyst_decision(
                db_path, oid, iid,
                verdict="TruePositive", status="Escalated", notes="Encoded PS + C2 port 4444"
            )
            hist = get_decision_history(db_path, oid, iid)
            self.assertEqual(len(hist), 1)
            self.assertEqual(hist.iloc[0]["status"], "Escalated")

            fb = export_feedback_df(db_path)
            self.assertGreater(len(fb), 0)

            # Blast radius query runs cleanly
            blast = find_ioc_blast_radius(db_path, ["FIN-WS-04"], oid, iid)
            self.assertIsNotNone(blast)

    def test_fastapi_endpoints_dashboard_simulate_and_feedback(self):
        import server

        resp_home = server.serve_home()
        self.assertTrue(os.path.exists(resp_home.path))

        data = server.get_dashboard(threshold=0.60)
        self.assertIn("kpis", data)
        self.assertGreater(data["kpis"]["total"], 0)

        sim_req = server.SimulateRequest(
            category="InitialAccess",
            entity_type="Ip",
            evidence_role="Impacted",
            detector_id=7,
            alert_title=6,
            has_ip=True,
            ip_address=27,
            has_mitre=True,
            mitre_techniques="T1078;T1110",
            hour=14,
            threshold=0.60,
        )
        sim_data = server.simulate_alert(sim_req)
        self.assertIn("risk_score", sim_data)
        self.assertIn("summary", sim_data["explanation"])

        first_id = data["alerts"][0]["alert_db_id"]
        exp_data = server.explain_alert(first_id, threshold=0.60)
        self.assertIn("explanation", exp_data)


if __name__ == "__main__":
    unittest.main()
