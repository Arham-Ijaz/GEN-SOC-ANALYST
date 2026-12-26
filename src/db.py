"""
SQLite persistence layer for GEN SOC ANALYST.

Stores both GUIDE ML-scored alerts and Raw Log Engine alerts,
incident-level queue state (New, In Progress, Escalated, Closed),
analyst decisions + history, and IOC blast-radius lookups.
"""

import json
import os
import sqlite3
from datetime import datetime, timezone
import pandas as pd

VALID_STATUSES = ["New", "In Progress", "Escalated", "Closed"]
VALID_VERDICTS = ["TruePositive", "BenignPositive", "FalsePositive", "Needs Further Investigation"]


def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection(db_path):
    """Open SQLite connection and ensure schema + migrations exist."""
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def _ensure_column(conn, table, col_name, col_def):
    existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if col_name not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")


def init_db(conn):
    """Create alerts, incidents, and decision_history tables if missing."""
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            batch_name TEXT,
            org_id INTEGER NOT NULL,
            incident_id INTEGER NOT NULL,
            alert_id TEXT,
            timestamp TEXT,
            category TEXT,
            entity_type TEXT,
            evidence_role TEXT,
            detector_id INTEGER,
            mitre_techniques TEXT,
            predicted_grade TEXT,
            confidence REAL,
            needs_review INTEGER,
            priority TEXT,
            prob_tp REAL,
            prob_bp REAL,
            prob_fp REAL,
            raw_json TEXT,
            imported_at TEXT,
            source_type TEXT DEFAULT 'GUIDE_ML',
            extracted_iocs TEXT DEFAULT '',
            rule_reasons TEXT DEFAULT '',
            raw_log TEXT DEFAULT ''
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            org_id INTEGER NOT NULL,
            incident_id INTEGER NOT NULL,
            alert_count INTEGER DEFAULT 0,
            risk_score REAL DEFAULT 0.0,
            max_prob_tp REAL DEFAULT 0.0,
            avg_confidence REAL DEFAULT 0.0,
            top_category TEXT,
            needs_review INTEGER DEFAULT 0,
            model_priority TEXT,
            status TEXT DEFAULT 'New',
            analyst_verdict TEXT DEFAULT '',
            analyst_notes TEXT DEFAULT '',
            latest_timestamp TEXT,
            updated_at TEXT,
            source_type TEXT DEFAULT 'GUIDE_ML',
            correlation_key TEXT DEFAULT '',
            PRIMARY KEY (org_id, incident_id)
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS decision_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL,
            incident_id INTEGER NOT NULL,
            verdict TEXT,
            status TEXT,
            notes TEXT,
            decided_at TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS alert_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_db_id INTEGER,
            org_id INTEGER,
            incident_id INTEGER,
            alert_id TEXT,
            category TEXT,
            detector_id INTEGER,
            predicted_grade TEXT,
            confidence REAL,
            risk_score REAL,
            analyst_action TEXT NOT NULL,
            notes TEXT DEFAULT '',
            decided_at TEXT NOT NULL
        )
        """
    )
    # Safe migrations if older DB file exists
    _ensure_column(conn, "alerts", "source_type", "TEXT DEFAULT 'GUIDE_ML'")
    _ensure_column(conn, "alerts", "extracted_iocs", "TEXT DEFAULT ''")
    _ensure_column(conn, "alerts", "rule_reasons", "TEXT DEFAULT ''")
    _ensure_column(conn, "alerts", "raw_log", "TEXT DEFAULT ''")
    _ensure_column(conn, "incidents", "source_type", "TEXT DEFAULT 'GUIDE_ML'")
    _ensure_column(conn, "incidents", "correlation_key", "TEXT DEFAULT ''")
    conn.commit()


def save_scored_batch(db_path, scored_df, batch_name="csv_import"):
    """
    Persist scored alerts (from either GUIDE ML or Raw Log Engine) into `alerts`
    and aggregate/upsert incident records into `incidents`.
    """
    conn = get_connection(db_path)
    cur = conn.cursor()
    now = _utc_now()

    alert_rows = []
    for _, r in scored_df.iterrows():
        raw_dict = {k: (None if pd.isna(v) else v) for k, v in r.to_dict().items()}
        src_type = str(r["SourceType"]) if "SourceType" in r and pd.notna(r["SourceType"]) else "GUIDE_ML"
        ext_iocs = str(r["ExtractedIOCs"]) if "ExtractedIOCs" in r and pd.notna(r["ExtractedIOCs"]) else ""
        rule_rsn = str(r["RuleReasons"]) if "RuleReasons" in r and pd.notna(r["RuleReasons"]) else ""
        raw_ln = str(r["RawLog"]) if "RawLog" in r and pd.notna(r["RawLog"]) else ""

        alert_rows.append((
            batch_name,
            int(r["OrgId"]),
            int(r["IncidentId"]),
            str(r["AlertId"]) if "AlertId" in r and pd.notna(r["AlertId"]) else "",
            str(r["Timestamp"]),
            str(r["Category"]) if pd.notna(r["Category"]) else "Missing",
            str(r["EntityType"]) if pd.notna(r["EntityType"]) else "Missing",
            str(r["EvidenceRole"]) if pd.notna(r["EvidenceRole"]) else "Missing",
            int(r["DetectorId"]) if pd.notna(r["DetectorId"]) else -1,
            str(r["MitreTechniques"]) if "MitreTechniques" in r and pd.notna(r["MitreTechniques"]) else "",
            str(r["PredictedGrade"]),
            float(r["Confidence"]),
            1 if bool(r["NeedsReview"]) else 0,
            str(r["Priority"]),
            float(r["Prob_TruePositive"]),
            float(r["Prob_BenignPositive"]),
            float(r["Prob_FalsePositive"]),
            json.dumps(raw_dict, default=str),
            now,
            src_type,
            ext_iocs,
            rule_rsn,
            raw_ln,
        ))

    cur.executemany(
        """
        INSERT INTO alerts (
            batch_name, org_id, incident_id, alert_id, timestamp, category,
            entity_type, evidence_role, detector_id, mitre_techniques,
            predicted_grade, confidence, needs_review, priority,
            prob_tp, prob_bp, prob_fp, raw_json, imported_at,
            source_type, extracted_iocs, rule_reasons, raw_log
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        alert_rows,
    )

    affected = scored_df[["OrgId", "IncidentId"]].drop_duplicates()
    for _, inc in affected.iterrows():
        oid, iid = int(inc["OrgId"]), int(inc["IncidentId"])
        rows = cur.execute(
            "SELECT * FROM alerts WHERE org_id = ? AND incident_id = ?",
            (oid, iid),
        ).fetchall()
        if not rows:
            continue

        alert_cnt = len(rows)
        max_tp = max(float(x["prob_tp"]) for x in rows)
        avg_conf = sum(float(x["confidence"]) for x in rows) / alert_cnt
        any_review = 1 if any(int(x["needs_review"]) == 1 for x in rows) else 0
        latest_ts = max(str(x["timestamp"]) for x in rows)
        cats = [str(x["category"]) for x in rows]
        top_cat = max(set(cats), key=cats.count)
        src_type = str(rows[0]["source_type"])

        # Extract correlation_key if present in raw_json
        corr_key = ""
        try:
            first_raw = json.loads(rows[0]["raw_json"])
            corr_key = str(first_raw.get("CorrelationKey", ""))
        except Exception:
            corr_key = ""

        prios = [str(x["priority"]) for x in rows]
        if "High" in prios:
            inc_prio = "High"
        elif "Needs Review" in prios:
            inc_prio = "Needs Review"
        elif "Medium" in prios:
            inc_prio = "Medium"
        else:
            inc_prio = "Low"

        risk_score = round(min(100.0, max_tp * 100.0 + min(alert_cnt - 1, 5) * 2.0), 1)

        existing = cur.execute(
            "SELECT status FROM incidents WHERE org_id = ? AND incident_id = ?",
            (oid, iid),
        ).fetchone()

        if existing:
            cur.execute(
                """
                UPDATE incidents
                SET alert_count=?, risk_score=?, max_prob_tp=?, avg_confidence=?,
                    top_category=?, needs_review=?, model_priority=?, latest_timestamp=?,
                    updated_at=?, source_type=?, correlation_key=?
                WHERE org_id=? AND incident_id=?
                """,
                (alert_cnt, risk_score, max_tp, round(avg_conf, 4), top_cat, any_review,
                 inc_prio, latest_ts, now, src_type, corr_key, oid, iid),
            )
        else:
            cur.execute(
                """
                INSERT INTO incidents (
                    org_id, incident_id, alert_count, risk_score, max_prob_tp,
                    avg_confidence, top_category, needs_review, model_priority,
                    status, analyst_verdict, analyst_notes, latest_timestamp, updated_at,
                    source_type, correlation_key
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'New', '', '', ?, ?, ?, ?)
                """,
                (oid, iid, alert_cnt, risk_score, max_tp, round(avg_conf, 4), top_cat,
                 any_review, inc_prio, latest_ts, now, src_type, corr_key),
            )

    conn.commit()
    conn.close()


def get_incidents_df(db_path):
    """Return all incidents sorted by risk_score descending."""
    conn = get_connection(db_path)
    df = pd.read_sql_query(
        "SELECT * FROM incidents ORDER BY risk_score DESC, latest_timestamp DESC",
        conn,
    )
    conn.close()
    return df


def get_all_alerts_df(db_path, limit=500):
    """Return stored alerts with their latest analyst action, ordered by risk descending."""
    conn = get_connection(db_path)
    df = pd.read_sql_query(
        """
        SELECT
            a.id AS alert_db_id,
            a.batch_name,
            a.org_id,
            a.incident_id,
            a.alert_id,
            a.timestamp,
            a.category,
            a.entity_type,
            a.evidence_role,
            a.detector_id,
            a.mitre_techniques,
            a.predicted_grade,
            a.confidence,
            a.needs_review,
            a.priority,
            a.prob_tp,
            a.prob_bp,
            a.prob_fp,
            a.raw_json,
            a.imported_at,
            COALESCE(
                (SELECT l.analyst_action FROM alert_audit_log l
                 WHERE l.alert_db_id = a.id ORDER BY l.id DESC LIMIT 1),
                ''
            ) AS analyst_action
        FROM alerts a
        ORDER BY a.prob_tp DESC, a.confidence DESC, a.id DESC
        LIMIT ?
        """,
        conn,
        params=(int(limit),),
    )
    conn.close()
    return df


def get_alert_by_db_id(db_path, alert_db_id):
    """Fetch a single stored alert row by its SQLite primary key."""
    conn = get_connection(db_path)
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_db_id),)).fetchone()
    conn.close()
    return dict(row) if row else None


def save_alert_feedback(db_path, alert_db_id, action, notes=""):
    """
    Record an analyst decision ('Confirmed Threat' or 'Dismissed') for an alert
    into alert_audit_log and sync the parent incident in incidents/decision_history.
    """
    conn = get_connection(db_path)
    cur = conn.cursor()
    row = cur.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_db_id),)).fetchone()
    if not row:
        conn.close()
        raise ValueError(f"Alert id {alert_db_id} not found in database.")

    now = _utc_now()
    risk_score = round(float(row["prob_tp"]) * 100.0, 1)

    cur.execute(
        """
        INSERT INTO alert_audit_log (
            alert_db_id, org_id, incident_id, alert_id, category, detector_id,
            predicted_grade, confidence, risk_score, analyst_action, notes, decided_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            int(alert_db_id),
            int(row["org_id"]),
            int(row["incident_id"]),
            str(row["alert_id"] or ""),
            str(row["category"] or ""),
            int(row["detector_id"] if row["detector_id"] is not None else -1),
            str(row["predicted_grade"] or ""),
            float(row["confidence"] or 0.0),
            risk_score,
            action,
            notes,
            now,
        ),
    )

    mapped_verdict = "TruePositive" if action == "Confirmed Threat" else "FalsePositive"
    mapped_status = "Escalated" if action == "Confirmed Threat" else "Closed"
    cur.execute(
        """
        UPDATE incidents
        SET analyst_verdict = ?, status = ?, analyst_notes = ?, updated_at = ?
        WHERE org_id = ? AND incident_id = ?
        """,
        (mapped_verdict, mapped_status, notes, now, int(row["org_id"]), int(row["incident_id"])),
    )
    cur.execute(
        """
        INSERT INTO decision_history (org_id, incident_id, verdict, status, notes, decided_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (int(row["org_id"]), int(row["incident_id"]), mapped_verdict, mapped_status, notes, now),
    )
    conn.commit()
    conn.close()
    return {"alert_db_id": int(alert_db_id), "action": action, "decided_at": now}


def get_alert_audit_log(db_path, action_filter=None, search=None):
    """Return persistent, filterable alert audit history from soc_triage.db."""
    conn = get_connection(db_path)
    query = "SELECT * FROM alert_audit_log WHERE 1=1"
    params = []
    if action_filter and action_filter != "All":
        query += " AND analyst_action = ?"
        params.append(action_filter)
    if search and search.strip():
        like = f"%{search.strip()}%"
        query += " AND (alert_id LIKE ? OR category LIKE ? OR CAST(detector_id AS TEXT) LIKE ? OR notes LIKE ?)"
        params.extend([like, like, like, like])
    query += " ORDER BY id DESC LIMIT 300"
    df = pd.read_sql_query(query, conn, params=params)
    conn.close()
    return df


def get_incident_alerts_df(db_path, org_id, incident_id):
    """Return all alerts for a specific incident sorted chronologically."""
    conn = get_connection(db_path)
    df = pd.read_sql_query(
        "SELECT * FROM alerts WHERE org_id = ? AND incident_id = ? ORDER BY timestamp ASC",
        conn,
        params=(int(org_id), int(incident_id)),
    )
    conn.close()
    return df


def get_all_alerts_df(db_path, limit=500):
    """Return stored alerts with their latest analyst action, ordered by risk descending."""
    conn = get_connection(db_path)
    df = pd.read_sql_query(
        """
        SELECT
            a.id AS alert_db_id,
            a.batch_name,
            a.org_id,
            a.incident_id,
            a.alert_id,
            a.timestamp,
            a.category,
            a.entity_type,
            a.evidence_role,
            a.detector_id,
            a.mitre_techniques,
            a.predicted_grade,
            a.confidence,
            a.needs_review,
            a.priority,
            a.prob_tp,
            a.prob_bp,
            a.prob_fp,
            a.raw_json,
            a.imported_at,
            COALESCE(
                (SELECT l.analyst_action FROM alert_audit_log l
                 WHERE l.alert_db_id = a.id ORDER BY l.id DESC LIMIT 1),
                ''
            ) AS analyst_action
        FROM alerts a
        ORDER BY a.prob_tp DESC, a.confidence DESC, a.id DESC
        LIMIT ?
        """,
        conn,
        params=(int(limit),),
    )
    conn.close()
    return df


def get_alert_by_db_id(db_path, alert_db_id):
    """Fetch a single stored alert row by its SQLite primary key."""
    conn = get_connection(db_path)
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_db_id),)).fetchone()
    conn.close()
    return dict(row) if row else None


def save_alert_feedback(db_path, alert_db_id, action, notes=""):
    """
    Record an analyst decision ('Confirmed Threat' or 'Dismissed') for an alert
    into alert_audit_log and sync the parent incident in incidents/decision_history.
    """
    conn = get_connection(db_path)
    cur = conn.cursor()
    row = cur.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_db_id),)).fetchone()
    if not row:
        conn.close()
        raise ValueError(f"Alert id {alert_db_id} not found in database.")

    now = _utc_now()
    risk_score = round(float(row["prob_tp"]) * 100.0, 1)

    cur.execute(
        """
        INSERT INTO alert_audit_log (
            alert_db_id, org_id, incident_id, alert_id, category, detector_id,
            predicted_grade, confidence, risk_score, analyst_action, notes, decided_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            int(alert_db_id),
            int(row["org_id"]),
            int(row["incident_id"]),
            str(row["alert_id"] or ""),
            str(row["category"] or ""),
            int(row["detector_id"] if row["detector_id"] is not None else -1),
            str(row["predicted_grade"] or ""),
            float(row["confidence"] or 0.0),
            risk_score,
            action,
            notes,
            now,
        ),
    )

    mapped_verdict = "TruePositive" if action == "Confirmed Threat" else "FalsePositive"
    mapped_status = "Escalated" if action == "Confirmed Threat" else "Closed"
    cur.execute(
        """
        UPDATE incidents
        SET analyst_verdict = ?, status = ?, analyst_notes = ?, updated_at = ?
        WHERE org_id = ? AND incident_id = ?
        """,
        (mapped_verdict, mapped_status, notes, now, int(row["org_id"]), int(row["incident_id"])),
    )
    cur.execute(
        """
        INSERT INTO decision_history (org_id, incident_id, verdict, status, notes, decided_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (int(row["org_id"]), int(row["incident_id"]), mapped_verdict, mapped_status, notes, now),
    )
    conn.commit()
    conn.close()
    return {"alert_db_id": int(alert_db_id), "action": action, "decided_at": now}


def get_alert_audit_log(db_path, action_filter=None, search=None):
    """Return persistent, filterable alert audit history from soc_triage.db."""
    conn = get_connection(db_path)
    query = "SELECT * FROM alert_audit_log WHERE 1=1"
    params = []
    if action_filter and action_filter != "All":
        query += " AND analyst_action = ?"
        params.append(action_filter)
    if search and search.strip():
        like = f"%{search.strip()}%"
        query += " AND (alert_id LIKE ? OR category LIKE ? OR CAST(detector_id AS TEXT) LIKE ? OR notes LIKE ?)"
        params.extend([like, like, like, like])
    query += " ORDER BY id DESC LIMIT 300"
    df = pd.read_sql_query(query, conn, params=params)
    conn.close()
    return df


def find_ioc_blast_radius(db_path, ioc_terms, exclude_org_id, exclude_incident_id):
    """
    Search stored alerts across OTHER incidents for matching IOC terms
    (IPs, hosts, users, hashes) to show blast radius.
    """
    clean_terms = [t.strip() for t in ioc_terms if t and len(t.strip()) >= 3]
    if not clean_terms:
        return pd.DataFrame()

    conn = get_connection(db_path)
    all_other = pd.read_sql_query(
        """
        SELECT org_id, incident_id, timestamp, category, priority, extracted_iocs, raw_log
        FROM alerts
        WHERE NOT (org_id = ? AND incident_id = ?)
        """,
        conn,
        params=(int(exclude_org_id), int(exclude_incident_id)),
    )
    conn.close()
    if all_other.empty:
        return all_other

    matches = []
    for _, row in all_other.iterrows():
        haystack = f"{row['extracted_iocs']} {row['raw_log']}"
        hit = [t for t in clean_terms if t in haystack]
        if hit:
            r = row.to_dict()
            r["matched_ioc"] = ", ".join(hit[:3])
            matches.append(r)

    return pd.DataFrame(matches)


def save_analyst_decision(db_path, org_id, incident_id, verdict, status, notes):
    """Save analyst decision on an incident and append to decision_history."""
    conn = get_connection(db_path)
    cur = conn.cursor()
    now = _utc_now()

    cur.execute(
        """
        UPDATE incidents
        SET analyst_verdict = ?, status = ?, analyst_notes = ?, updated_at = ?
        WHERE org_id = ? AND incident_id = ?
        """,
        (verdict, status, notes, now, int(org_id), int(incident_id)),
    )
    cur.execute(
        """
        INSERT INTO decision_history (org_id, incident_id, verdict, status, notes, decided_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (int(org_id), int(incident_id), verdict, status, notes, now),
    )
    conn.commit()
    conn.close()


def get_decision_history(db_path, org_id=None, incident_id=None):
    """Fetch decision history (for one incident or all incidents)."""
    conn = get_connection(db_path)
    if org_id is not None and incident_id is not None:
        df = pd.read_sql_query(
            "SELECT * FROM decision_history WHERE org_id = ? AND incident_id = ? ORDER BY decided_at DESC",
            conn,
            params=(int(org_id), int(incident_id)),
        )
    else:
        df = pd.read_sql_query(
            "SELECT * FROM decision_history ORDER BY decided_at DESC",
            conn,
        )
    conn.close()
    return df


def get_all_alerts_df(db_path, limit=500):
    """Return stored alerts with their latest analyst action, ordered by risk descending."""
    conn = get_connection(db_path)
    df = pd.read_sql_query(
        """
        SELECT
            a.id AS alert_db_id,
            a.batch_name,
            a.org_id,
            a.incident_id,
            a.alert_id,
            a.timestamp,
            a.category,
            a.entity_type,
            a.evidence_role,
            a.detector_id,
            a.mitre_techniques,
            a.predicted_grade,
            a.confidence,
            a.needs_review,
            a.priority,
            a.prob_tp,
            a.prob_bp,
            a.prob_fp,
            a.raw_json,
            a.imported_at,
            COALESCE(
                (SELECT l.analyst_action FROM alert_audit_log l
                 WHERE l.alert_db_id = a.id ORDER BY l.id DESC LIMIT 1),
                ''
            ) AS analyst_action
        FROM alerts a
        ORDER BY a.prob_tp DESC, a.confidence DESC, a.id DESC
        LIMIT ?
        """,
        conn,
        params=(int(limit),),
    )
    conn.close()
    return df


def get_alert_by_db_id(db_path, alert_db_id):
    """Fetch a single stored alert row by its SQLite primary key."""
    conn = get_connection(db_path)
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_db_id),)).fetchone()
    conn.close()
    return dict(row) if row else None


def save_alert_feedback(db_path, alert_db_id, action, notes=""):
    """
    Record an analyst decision ('Confirmed Threat' or 'Dismissed') for an alert
    into alert_audit_log and sync the parent incident in incidents/decision_history.
    """
    conn = get_connection(db_path)
    cur = conn.cursor()
    row = cur.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_db_id),)).fetchone()
    if not row:
        conn.close()
        raise ValueError(f"Alert id {alert_db_id} not found in database.")

    now = _utc_now()
    risk_score = round(float(row["prob_tp"]) * 100.0, 1)

    cur.execute(
        """
        INSERT INTO alert_audit_log (
            alert_db_id, org_id, incident_id, alert_id, category, detector_id,
            predicted_grade, confidence, risk_score, analyst_action, notes, decided_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            int(alert_db_id),
            int(row["org_id"]),
            int(row["incident_id"]),
            str(row["alert_id"] or ""),
            str(row["category"] or ""),
            int(row["detector_id"] if row["detector_id"] is not None else -1),
            str(row["predicted_grade"] or ""),
            float(row["confidence"] or 0.0),
            risk_score,
            action,
            notes,
            now,
        ),
    )

    mapped_verdict = "TruePositive" if action == "Confirmed Threat" else "FalsePositive"
    mapped_status = "Escalated" if action == "Confirmed Threat" else "Closed"
    cur.execute(
        """
        UPDATE incidents
        SET analyst_verdict = ?, status = ?, analyst_notes = ?, updated_at = ?
        WHERE org_id = ? AND incident_id = ?
        """,
        (mapped_verdict, mapped_status, notes, now, int(row["org_id"]), int(row["incident_id"])),
    )
    cur.execute(
        """
        INSERT INTO decision_history (org_id, incident_id, verdict, status, notes, decided_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (int(row["org_id"]), int(row["incident_id"]), mapped_verdict, mapped_status, notes, now),
    )
    conn.commit()
    conn.close()
    return {"alert_db_id": int(alert_db_id), "action": action, "decided_at": now}


def get_alert_audit_log(db_path, action_filter=None, search=None):
    """Return persistent, filterable alert audit history from soc_triage.db."""
    conn = get_connection(db_path)
    query = "SELECT * FROM alert_audit_log WHERE 1=1"
    params = []
    if action_filter and action_filter != "All":
        query += " AND analyst_action = ?"
        params.append(action_filter)
    if search and search.strip():
        like = f"%{search.strip()}%"
        query += " AND (alert_id LIKE ? OR category LIKE ? OR CAST(detector_id AS TEXT) LIKE ? OR notes LIKE ?)"
        params.extend([like, like, like, like])
    query += " ORDER BY id DESC LIMIT 300"
    df = pd.read_sql_query(query, conn, params=params)
    conn.close()
    return df


def export_feedback_df(db_path):
    """Export analyst-reviewed alerts joined with their human verdict for retraining."""
    conn = get_connection(db_path)
    df = pd.read_sql_query(
        """
        SELECT
            a.source_type, a.org_id, a.incident_id, a.alert_id, a.timestamp, a.category,
            a.entity_type, a.evidence_role, a.detector_id, a.mitre_techniques,
            a.predicted_grade, a.confidence, a.extracted_iocs,
            i.analyst_verdict, i.status, i.analyst_notes, i.updated_at AS decided_at
        FROM alerts a
        INNER JOIN incidents i
            ON a.org_id = i.org_id AND a.incident_id = i.incident_id
        WHERE i.analyst_verdict != ''
        ORDER BY i.updated_at DESC
        """,
        conn,
    )
    conn.close()
    return df


def get_all_alerts_df(db_path, limit=500):
    """Return stored alerts with their latest analyst action, ordered by risk descending."""
    conn = get_connection(db_path)
    df = pd.read_sql_query(
        """
        SELECT
            a.id AS alert_db_id,
            a.batch_name,
            a.org_id,
            a.incident_id,
            a.alert_id,
            a.timestamp,
            a.category,
            a.entity_type,
            a.evidence_role,
            a.detector_id,
            a.mitre_techniques,
            a.predicted_grade,
            a.confidence,
            a.needs_review,
            a.priority,
            a.prob_tp,
            a.prob_bp,
            a.prob_fp,
            a.raw_json,
            a.imported_at,
            COALESCE(
                (SELECT l.analyst_action FROM alert_audit_log l
                 WHERE l.alert_db_id = a.id ORDER BY l.id DESC LIMIT 1),
                ''
            ) AS analyst_action
        FROM alerts a
        ORDER BY a.prob_tp DESC, a.confidence DESC, a.id DESC
        LIMIT ?
        """,
        conn,
        params=(int(limit),),
    )
    conn.close()
    return df


def get_alert_by_db_id(db_path, alert_db_id):
    """Fetch a single stored alert row by its SQLite primary key."""
    conn = get_connection(db_path)
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_db_id),)).fetchone()
    conn.close()
    return dict(row) if row else None


def save_alert_feedback(db_path, alert_db_id, action, notes=""):
    """
    Record an analyst decision ('Confirmed Threat' or 'Dismissed') for an alert
    into alert_audit_log and sync the parent incident in incidents/decision_history.
    """
    conn = get_connection(db_path)
    cur = conn.cursor()
    row = cur.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_db_id),)).fetchone()
    if not row:
        conn.close()
        raise ValueError(f"Alert id {alert_db_id} not found in database.")

    now = _utc_now()
    risk_score = round(float(row["prob_tp"]) * 100.0, 1)

    cur.execute(
        """
        INSERT INTO alert_audit_log (
            alert_db_id, org_id, incident_id, alert_id, category, detector_id,
            predicted_grade, confidence, risk_score, analyst_action, notes, decided_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            int(alert_db_id),
            int(row["org_id"]),
            int(row["incident_id"]),
            str(row["alert_id"] or ""),
            str(row["category"] or ""),
            int(row["detector_id"] if row["detector_id"] is not None else -1),
            str(row["predicted_grade"] or ""),
            float(row["confidence"] or 0.0),
            risk_score,
            action,
            notes,
            now,
        ),
    )

    mapped_verdict = "TruePositive" if action == "Confirmed Threat" else "FalsePositive"
    mapped_status = "Escalated" if action == "Confirmed Threat" else "Closed"
    cur.execute(
        """
        UPDATE incidents
        SET analyst_verdict = ?, status = ?, analyst_notes = ?, updated_at = ?
        WHERE org_id = ? AND incident_id = ?
        """,
        (mapped_verdict, mapped_status, notes, now, int(row["org_id"]), int(row["incident_id"])),
    )
    cur.execute(
        """
        INSERT INTO decision_history (org_id, incident_id, verdict, status, notes, decided_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (int(row["org_id"]), int(row["incident_id"]), mapped_verdict, mapped_status, notes, now),
    )
    conn.commit()
    conn.close()
    return {"alert_db_id": int(alert_db_id), "action": action, "decided_at": now}


def get_alert_audit_log(db_path, action_filter=None, search=None):
    """Return persistent, filterable alert audit history from soc_triage.db."""
    conn = get_connection(db_path)
    query = "SELECT * FROM alert_audit_log WHERE 1=1"
    params = []
    if action_filter and action_filter != "All":
        query += " AND analyst_action = ?"
        params.append(action_filter)
    if search and search.strip():
        like = f"%{search.strip()}%"
        query += " AND (alert_id LIKE ? OR category LIKE ? OR CAST(detector_id AS TEXT) LIKE ? OR notes LIKE ?)"
        params.extend([like, like, like, like])
    query += " ORDER BY id DESC LIMIT 300"
    df = pd.read_sql_query(query, conn, params=params)
    conn.close()
    return df
