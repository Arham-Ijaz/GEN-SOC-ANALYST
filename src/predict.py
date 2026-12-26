"""
Inference, Needs-Review confidence gating, and honest local feature attribution
for GEN SOC ANALYST.

The model NEVER closes, suppresses, or isolates anything automatically;
low-confidence alerts are flagged as 'Needs Review' for human L1 decision.
"""

import json
import os
import joblib
import numpy as np
import pandas as pd

PRIORITY_MAP = {
    "TruePositive": "High",
    "BenignPositive": "Medium",
    "FalsePositive": "Low",
}

CATEGORY_CHECKLISTS = {
    "InitialAccess": [
        "Verify sign-in IP geolocation, ASN, and MFA challenge result.",
        "Check if user reported unexpected login or password reset.",
        "Inspect anomalous inbox rules or OAuth app consents.",
    ],
    "LateralMovement": [
        "Check source and destination hostnames for authorized admin activity.",
        "Inspect SMB/WinRM/RDP session logs around the alert timestamp.",
        "Verify whether the account has legitimate jump-host privileges.",
    ],
    "Exfiltration": [
        "Measure outbound bytes/destination domain against baseline.",
        "Confirm if destination is an approved cloud storage or partner endpoint.",
        "Check DLP logs for sensitive file transfers.",
    ],
    "CommandAndControl": [
        "Check destination IP/URL reputation and beaconing periodicity.",
        "Inspect parent process tree and command-line arguments on host.",
        "Verify if traffic belongs to an approved update or telemetry service.",
    ],
    "CredentialAccess": [
        "Check for LSASS access, Kerberoasting, or brute-force failures.",
        "Confirm if a security scanner or PAM tool was running.",
        "Review recent privilege changes for the affected account.",
    ],
    "Execution": [
        "Inspect process command line, parent process, and script path.",
        "Verify file hash signature and signer reputation.",
        "Check if execution matches a scheduled deployment or admin script.",
    ],
    "Malware": [
        "Verify file hash (SHA256) and quarantine status on endpoint.",
        "Check if file was executed or only written to disk.",
        "Scan host for persistence mechanisms (registry, scheduled tasks).",
    ],
    "Ransomware": [
        "Escalate immediately if mass file rename/encryption behavior is present.",
        "Verify endpoint isolation readiness and backup integrity.",
        "Check for shadow-copy deletion commands.",
    ],
}

DEFAULT_CHECKLIST = [
    "Confirm whether the alert involves a critical asset or privileged user.",
    "Correlate timestamp with other alerts in the same IncidentId.",
    "Check change-management tickets or known admin tools before deciding.",
]


def load_model_and_metrics(models_dir):
    """Load the saved sklearn Pipeline and training metrics JSON."""
    pipeline_path = os.path.join(models_dir, "soc_pipeline.joblib")
    metrics_path = os.path.join(models_dir, "metrics.json")

    pipeline = joblib.load(pipeline_path)
    metrics = {}
    if os.path.exists(metrics_path):
        with open(metrics_path, "r", encoding="utf-8") as f:
            metrics = json.load(f)
    return pipeline, metrics


def get_checklist_for_category(category):
    """Return a practical L1 investigation checklist for the alert's Category."""
    return CATEGORY_CHECKLISTS.get(str(category), DEFAULT_CHECKLIST)


def predict_alerts(df_input, pipeline, metrics=None):
    """
    Run batch prediction on validated alert rows.
    Applies tuned TP threshold and 'Needs Review' confidence threshold from metrics.json.
    """
    df = df_input.copy()
    X = df.drop(columns=["IncidentGrade"], errors="ignore")

    probas = pipeline.predict_proba(X)
    classes = list(pipeline.classes_)
    tp_threshold = (metrics or {}).get("tp_threshold", 0.50)
    conf_threshold = (metrics or {}).get("confidence_threshold", 0.60)

    if tp_threshold is not None and tp_threshold < 0.50 and "TruePositive" in classes:
        tp_idx = classes.index("TruePositive")
        preds = [
            "TruePositive" if row[tp_idx] >= tp_threshold else classes[int(np.argmax(row))]
            for row in probas
        ]
    else:
        preds = [classes[int(np.argmax(row))] for row in probas]

    confidences = np.max(probas, axis=1)
    needs_review = confidences < float(conf_threshold)

    result = df.copy()
    result["PredictedGrade"] = preds
    result["Confidence"] = np.round(confidences, 4)
    result["NeedsReview"] = needs_review
    result["Priority"] = [
        "Needs Review" if nr else PRIORITY_MAP.get(p, "Medium")
        for p, nr in zip(preds, needs_review)
    ]

    for cls_name in ["TruePositive", "BenignPositive", "FalsePositive"]:
        idx = classes.index(cls_name) if cls_name in classes else -1
        result[f"Prob_{cls_name}"] = np.round(probas[:, idx], 4) if idx >= 0 else 0.0

    return result


def explain_single_alert(alert_row_df, pipeline, target_class):
    """
    Compute honest local feature contributions for a single alert row by measuring
    how much the model's predicted probability for `target_class` changes when
    each engineered feature is neutralized to a baseline value (0 / 'Missing').
    """
    X = alert_row_df.drop(columns=["IncidentGrade"], errors="ignore").iloc[[0]]
    pre = pipeline.named_steps["preprocessor"]
    feat_eng = pre.named_steps["features"]
    col_tf = pre.named_steps["encode_scale"]
    clf = pipeline.named_steps["classifier"]

    classes = list(pipeline.classes_)
    if target_class not in classes:
        return []
    cls_idx = classes.index(target_class)

    eng_df = feat_eng.transform(X)
    base_prob = float(clf.predict_proba(col_tf.transform(eng_df))[0, cls_idx])

    contributions = []
    # Build perturbed copies for each engineered column
    perturbed_rows = []
    tested_cols = []
    for col in eng_df.columns:
        val = eng_df.iloc[0][col]
        if col in ["Category", "EntityType", "EvidenceRole", "OSFamily"]:
            if str(val) == "Missing":
                continue
            mod = eng_df.copy()
            mod.iloc[0, mod.columns.get_loc(col)] = "Missing"
        else:
            if float(val) == 0.0:
                continue
            mod = eng_df.copy()
            mod.iloc[0, mod.columns.get_loc(col)] = 0
        perturbed_rows.append(mod)
        tested_cols.append((col, val))

    if not perturbed_rows:
        return []

    batch_mod = pd.concat(perturbed_rows, ignore_index=True)
    mod_probs = clf.predict_proba(col_tf.transform(batch_mod))[:, cls_idx]

    for (col, val), mp in zip(tested_cols, mod_probs):
        delta = base_prob - float(mp)
        if abs(delta) >= 0.005:
            contributions.append({
                "feature": col,
                "value": str(val) if isinstance(val, str) else round(float(val), 3),
                "impact": round(delta, 4),
            })

    contributions.sort(key=lambda x: -abs(x["impact"]))
    return contributions[:8]


def build_plain_english_explanation(alert_row_df, pipeline, pred_grade, confidence, prob_tp):
    """
    Translate an alert's prediction into plain-English SOC analyst reasons
    (detector frequency, alert title rarity, MITRE presence, entity signals).
    """
    X = alert_row_df.drop(columns=["IncidentGrade"], errors="ignore").iloc[[0]]
    feat_eng = pipeline.named_steps["preprocessor"].named_steps["features"]
    eng = feat_eng.transform(X).iloc[0]

    det_freq = float(eng.get("DetectorId_freq", 0.0))
    title_freq = float(eng.get("AlertTitle_freq", 0.0))
    has_mitre = int(eng.get("has_mitre", 0)) == 1
    mitre_cnt = int(eng.get("mitre_count", 0))
    entity_cnt = int(eng.get("entity_signal_count", 0))

    if det_freq == 0.0:
        detector_status = "Unseen / brand-new detector signature"
    elif det_freq < 3.5:
        detector_status = "Rare detector (triggers infrequently)"
    elif det_freq < 6.5:
        detector_status = "Moderate-volume detector"
    else:
        detector_status = "High-volume / noisy detector"

    if title_freq == 0.0:
        title_status = "Unseen alert title pattern"
    elif title_freq < 3.5:
        title_status = "Uncommon alert title (elevated suspicion)"
    elif title_freq < 6.5:
        title_status = "Moderately common alert title"
    else:
        title_status = "Frequent / routine alert title"

    active_signals = []
    signal_labels = [
        ("has_IpAddress", "External/Network IP"),
        ("has_Sha256", "File Hash (SHA256)"),
        ("has_Url", "URL Indicator"),
        ("has_DeviceId", "Endpoint Device"),
        ("has_AccountSid", "User Account"),
        ("has_NetworkMessageId", "Email Message"),
        ("has_RegistryKey", "Windows Registry"),
        ("has_FileName", "File Artifact"),
    ]
    for col, lbl in signal_labels:
        if int(eng.get(col, 0)) == 1:
            active_signals.append(lbl)

    mitre_raw = str(X.iloc[0].get("MitreTechniques", "") or "")
    mitre_codes = [m.strip() for m in mitre_raw.split(";") if m.strip() and m.strip().lower() != "nan"]

    reasons = []
    if det_freq < 3.5:
        reasons.append("this detector fires rarely on routine traffic")
    elif det_freq >= 6.5:
        reasons.append("this detector is high-volume and often produces routine noise")

    if title_freq < 3.5:
        reasons.append("the alert title is uncommon")
    if has_mitre:
        reasons.append(f"{mitre_cnt} MITRE ATT&CK technique(s) are mapped")
    else:
        reasons.append("no MITRE ATT&CK technique was attached")
    if entity_cnt >= 2:
        reasons.append(f"{entity_cnt} linked entity signals were observed ({', '.join(active_signals[:3])})")

    if pred_grade == "TruePositive":
        verdict_phrase = "Flagged as a Critical Threat"
    elif pred_grade == "BenignPositive":
        verdict_phrase = "Classified as Authorized / Benign Activity"
    else:
        verdict_phrase = "Classified as a Safe / False Alarm"

    summary = f"{verdict_phrase} ({confidence*100:.0f}% confidence) because " + ", and ".join(reasons[:3]) + "."

    return {
        "summary": summary,
        "detector_frequency": detector_status,
        "title_rarity": title_status,
        "mitre_present": has_mitre,
        "mitre_codes": mitre_codes,
        "active_signals": active_signals,
        "entity_signal_count": entity_cnt,
        "risk_score": round(float(prob_tp) * 100.0, 1),
    }
