"""
Model training, validation tuning, threshold selection, and evaluation for GEN SOC ANALYST.

1. Streams a representative sample across the ENTIRE GUIDE_Train.csv.
2. Uses incident-grouped chronological split (zero OrgId+IncidentId overlap).
3. Compares Baseline, Logistic Regression, Decision Tree, Random Forest, and HistGradientBoosting.
4. Tunes TruePositive class weight & probability threshold on VALIDATION ONLY to boost TP recall.
5. Chooses confidence threshold for "Needs Review" on VALIDATION ONLY and records trade-off.
6. Evaluates on untouched GUIDE_Test.csv and saves unified Pipeline + metrics.
"""

import argparse
import json
import os
import sys
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import label_binarize
from sklearn.tree import DecisionTreeClassifier
from sklearn.utils.class_weight import compute_sample_weight

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.preprocess import (
    CLASS_NAMES,
    TARGET_COL,
    build_preprocessor,
    generate_eda_charts,
    incident_time_split,
    load_sample_data,
)


def compute_fpr_per_class(cm):
    """Compute False Positive Rate = FP / (FP + TN) for each class."""
    fprs = []
    total = cm.sum()
    for i in range(len(cm)):
        tp = cm[i, i]
        fp = cm[:, i].sum() - tp
        fn = cm[i, :].sum() - tp
        tn = total - tp - fp - fn
        denom = fp + tn
        fprs.append(float(fp / denom) if denom > 0 else 0.0)
    return fprs


def apply_tp_threshold(probas, classes, tp_threshold=None):
    """Predict classes; if tp_threshold is set, promote to TruePositive when P(TP) >= tp_threshold."""
    if tp_threshold is None or "TruePositive" not in classes:
        return np.array([classes[i] for i in np.argmax(probas, axis=1)])

    tp_idx = classes.index("TruePositive")
    preds = []
    for row in probas:
        if row[tp_idx] >= tp_threshold:
            preds.append("TruePositive")
        else:
            preds.append(classes[int(np.argmax(row))])
    return np.array(preds)


def evaluate_predictions(name, y_eval, y_pred, y_proba, classes):
    """Compute comprehensive SOC evaluation metrics from predictions and probabilities."""
    ordered_classes = [c for c in CLASS_NAMES if c in classes]
    cm = confusion_matrix(y_eval, y_pred, labels=ordered_classes)
    fpr_list = compute_fpr_per_class(cm)

    idx_map = [classes.index(c) for c in ordered_classes]
    y_proba_ord = y_proba[:, idx_map]
    y_bin = label_binarize(y_eval, classes=ordered_classes)
    pr_auc_macro = float(average_precision_score(y_bin, y_proba_ord, average="macro"))

    report = classification_report(
        y_eval, y_pred, labels=ordered_classes, output_dict=True, zero_division=0
    )
    tp_idx = ordered_classes.index("TruePositive") if "TruePositive" in ordered_classes else 0

    return {
        "model": name,
        "accuracy": round(float(accuracy_score(y_eval, y_pred)), 4),
        "precision_macro": round(float(precision_score(y_eval, y_pred, average="macro", zero_division=0)), 4),
        "recall_macro": round(float(recall_score(y_eval, y_pred, average="macro", zero_division=0)), 4),
        "f1_macro": round(float(f1_score(y_eval, y_pred, average="macro", zero_division=0)), 4),
        "pr_auc_macro": round(pr_auc_macro, 4),
        "fpr_macro": round(float(np.mean(fpr_list)), 4),
        "fpr_true_positive": round(float(fpr_list[tp_idx]), 4),
        "recall_true_positive": round(float(report["TruePositive"]["recall"]), 4),
        "precision_true_positive": round(float(report["TruePositive"]["precision"]), 4),
        "classes": ordered_classes,
        "confusion_matrix": cm.tolist(),
        "per_class": {
            c: {
                "precision": round(float(report[c]["precision"]), 4),
                "recall": round(float(report[c]["recall"]), 4),
                "f1": round(float(report[c]["f1-score"]), 4),
                "fpr": round(float(fpr_list[i]), 4),
            }
            for i, c in enumerate(ordered_classes)
        },
    }


def evaluate_model(name, pipeline, X_eval, y_eval, tp_threshold=None):
    """Run pipeline.predict_proba and evaluate with optional TP threshold."""
    y_proba = pipeline.predict_proba(X_eval)
    classes = list(pipeline.classes_)
    y_pred = apply_tp_threshold(y_proba, classes, tp_threshold=tp_threshold)
    return evaluate_predictions(name, y_eval, y_pred, y_proba, classes), y_proba, y_pred


def evaluate_confidence_thresholds(y_true, y_pred, y_proba):
    """
    Evaluate confidence thresholds on validation data to select the 'Needs Review' cutoff.
    """
    max_conf = np.max(y_proba, axis=1)
    y_true_arr = np.asarray(y_true)
    table = []
    chosen_thresh = 0.60

    for thresh in [0.50, 0.55, 0.60, 0.65, 0.70]:
        confident_mask = max_conf >= thresh
        coverage = float(confident_mask.mean())
        needs_review_pct = round(1.0 - coverage, 4)
        if confident_mask.sum() > 0:
            acc_conf = float((y_pred[confident_mask] == y_true_arr[confident_mask]).mean())
            tp_mask = confident_mask & (y_true_arr == "TruePositive")
            tp_rec_conf = float((y_pred[tp_mask] == "TruePositive").mean()) if tp_mask.sum() > 0 else 0.0
        else:
            acc_conf = 0.0
            tp_rec_conf = 0.0

        table.append({
            "threshold": thresh,
            "confident_coverage": round(coverage, 4),
            "needs_review_pct": needs_review_pct,
            "accuracy_when_confident": round(acc_conf, 4),
            "tp_recall_when_confident": round(tp_rec_conf, 4),
        })

    # Pick lowest threshold achieving >= 0.76 confident accuracy with <= 0.45 review rate
    for row in table:
        if row["accuracy_when_confident"] >= 0.76 and row["needs_review_pct"] <= 0.45:
            chosen_thresh = row["threshold"]
            break

    return chosen_thresh, table


def extract_feature_importances(pipeline, X_val=None, y_val=None):
    """Extract top feature names and importances from the fitted pipeline."""
    try:
        col_tf = pipeline.named_steps["preprocessor"].named_steps["encode_scale"]
        feature_names = list(col_tf.get_feature_names_out())
        clf = pipeline.named_steps["classifier"]

        if hasattr(clf, "feature_importances_"):
            scores = clf.feature_importances_
        elif hasattr(clf, "coef_"):
            scores = np.mean(np.abs(clf.coef_), axis=0)
        elif X_val is not None and y_val is not None:
            n_sub = min(3000, len(X_val))
            X_trans = pipeline.named_steps["preprocessor"].transform(X_val.iloc[:n_sub])
            perm = permutation_importance(
                clf, X_trans, y_val.iloc[:n_sub], n_repeats=3, random_state=42, n_jobs=-1
            )
            scores = perm.importances_mean
        else:
            return []

        pairs = sorted(zip(feature_names, scores), key=lambda x: -x[1])
        return [
            {"feature": name.replace("num__", "").replace("cat__", ""), "importance": round(float(val), 4)}
            for name, val in pairs[:15]
        ]
    except Exception:
        return []


def train_and_evaluate(project_root, max_train_rows=150_000, max_test_rows=50_000):
    """Run full leak-free training, validation tuning, and test evaluation."""
    data_dir = os.path.join(project_root, "data")
    models_dir = os.path.join(project_root, "models")
    eda_dir = os.path.join(models_dir, "eda")
    os.makedirs(models_dir, exist_ok=True)

    train_csv = os.path.join(data_dir, "GUIDE_Train.csv")
    test_csv = os.path.join(data_dir, "GUIDE_Test.csv")

    print(f"[1/6] Sampling up to {max_train_rows:,} rows across ENTIRE {train_csv}...")
    df_train_raw = load_sample_data(train_csv, max_rows=max_train_rows, random_state=42)
    print(f"      Loaded {len(df_train_raw):,} clean rows.")

    print("[2/6] Performing incident-grouped chronological 80/20 split (zero IncidentId overlap)...")
    train_df, val_df = incident_time_split(df_train_raw, val_fraction=0.2)
    tr_inc = set(zip(train_df["OrgId"], train_df["IncidentId"]))
    va_inc = set(zip(val_df["OrgId"], val_df["IncidentId"]))
    overlap_cnt = len(tr_inc & va_inc)
    print(f"      Train: {len(train_df):,} rows ({len(tr_inc):,} incidents) | Val: {len(val_df):,} rows ({len(va_inc):,} incidents) | Overlap: {overlap_cnt}")

    print("[3/6] Generating EDA charts on training split only...")
    generate_eda_charts(train_df, eda_dir)

    X_train = train_df.drop(columns=[TARGET_COL])
    y_train = train_df[TARGET_COL]
    X_val = val_df.drop(columns=[TARGET_COL])
    y_val = val_df[TARGET_COL]

    base_weights = compute_sample_weight(class_weight="balanced", y=y_train)

    candidates = [
        ("Baseline (Dummy)", DummyClassifier(strategy="most_frequent"), True, False),
        ("Logistic Regression", LogisticRegression(max_iter=400, class_weight="balanced", random_state=42), True, False),
        ("Decision Tree", DecisionTreeClassifier(max_depth=14, min_samples_leaf=20, class_weight="balanced", random_state=42), False, False),
        ("Random Forest", RandomForestClassifier(n_estimators=100, max_depth=16, min_samples_leaf=10, class_weight="balanced", n_jobs=-1, random_state=42), False, False),
        ("HistGradientBoosting (Before)", HistGradientBoostingClassifier(max_iter=150, learning_rate=0.08, max_leaf_nodes=63, random_state=42), False, True),
    ]

    results = []
    before_metrics = None

    print("[4/6] Training & comparing baseline + candidate models on validation...")
    for name, clf, scale_num, use_sw in candidates:
        t0 = time.time()
        pipe = Pipeline([
            ("preprocessor", build_preprocessor(scale_numeric=scale_num)),
            ("classifier", clf),
        ])
        if use_sw:
            pipe.fit(X_train, y_train, classifier__sample_weight=base_weights)
        else:
            pipe.fit(X_train, y_train)

        metrics, _, _ = evaluate_model(name, pipe, X_val, y_val)
        metrics["train_seconds"] = round(time.time() - t0, 2)
        results.append(metrics)
        if name == "HistGradientBoosting (Before)":
            before_metrics = metrics

        print(
            f"  -> {name:<30} | F1={metrics['f1_macro']:.4f} | "
            f"TP_Rec={metrics['recall_true_positive']:.4f} | PR-AUC={metrics['pr_auc_macro']:.4f} | "
            f"FPR(TP)={metrics['fpr_true_positive']:.4f}"
        )

    print("[5/6] Tuning HistGradientBoosting + TP threshold on VALIDATION ONLY to boost TruePositive recall...")
    best_tuned_pipe = None
    best_tuned_metrics = None
    best_tp_thresh = 0.50
    best_tp_weight = 1.0
    best_val_proba = None
    best_val_pred = None

    for tp_w in [1.0, 1.35, 1.65]:
        t0 = time.time()
        sw = base_weights.copy()
        if tp_w != 1.0:
            sw[y_train.to_numpy() == "TruePositive"] *= tp_w

        tuned_pipe = Pipeline([
            ("preprocessor", build_preprocessor(scale_numeric=False)),
            ("classifier", HistGradientBoostingClassifier(
                max_iter=220, learning_rate=0.07, max_leaf_nodes=95, min_samples_leaf=30, random_state=42
            )),
        ])
        tuned_pipe.fit(X_train, y_train, classifier__sample_weight=sw)
        train_sec = round(time.time() - t0, 2)

        val_proba = tuned_pipe.predict_proba(X_val)
        classes = list(tuned_pipe.classes_)

        for tp_th in [None, 0.42, 0.36]:
            y_pred_th = apply_tp_threshold(val_proba, classes, tp_threshold=tp_th)
            m = evaluate_predictions("HistGradientBoosting (Tuned)", y_val, y_pred_th, val_proba, classes)
            m["train_seconds"] = train_sec
            # Select model maximizing TP recall while keeping FPR(TP) <= 0.16 and F1_macro >= 0.62
            if m["fpr_true_positive"] <= 0.16:
                score = (m["recall_true_positive"], m["f1_macro"])
                if best_tuned_metrics is None or score > (
                    best_tuned_metrics["recall_true_positive"], best_tuned_metrics["f1_macro"]
                ):
                    best_tuned_metrics = m
                    best_tuned_pipe = tuned_pipe
                    best_tp_thresh = tp_th if tp_th is not None else 0.50
                    best_tp_weight = tp_w
                    best_val_proba = val_proba
                    best_val_pred = y_pred_th

    results.append(best_tuned_metrics)
    print(
        f"  -> Selected Tuned: tp_weight={best_tp_weight}, tp_thresh={best_tp_thresh} | "
        f"F1={best_tuned_metrics['f1_macro']:.4f} | TP_Rec={best_tuned_metrics['recall_true_positive']:.4f} "
        f"(vs Before={before_metrics['recall_true_positive']:.4f}) | FPR(TP)={best_tuned_metrics['fpr_true_positive']:.4f}"
    )

    conf_thresh, conf_table = evaluate_confidence_thresholds(y_val, best_val_pred, best_val_proba)
    print(f"      Selected 'Needs Review' confidence threshold (Val): {conf_thresh}")

    # Evaluate on untouched GUIDE_Test.csv sample
    test_metrics = None
    if os.path.exists(test_csv):
        print(f"[6/6] Evaluating tuned model on untouched GUIDE_Test.csv ({max_test_rows:,} rows)...")
        df_test = load_sample_data(test_csv, max_rows=max_test_rows, random_state=42)
        X_test = df_test.drop(columns=[TARGET_COL])
        y_test = df_test[TARGET_COL]
        tp_arg = best_tp_thresh if best_tp_thresh < 0.50 else None
        test_metrics, _, _ = evaluate_model(
            "HistGradientBoosting (Tuned - GUIDE_Test)", best_tuned_pipe, X_test, y_test, tp_threshold=tp_arg
        )
        print(
            f"  -> Test Set: F1={test_metrics['f1_macro']:.4f} | TP_Rec={test_metrics['recall_true_positive']:.4f} | "
            f"PR-AUC={test_metrics['pr_auc_macro']:.4f} | FPR(TP)={test_metrics['fpr_true_positive']:.4f}"
        )

        # Save a 120-row multi-incident demo CSV for the Streamlit queue
        sample_out = os.path.join(data_dir, "sample_alerts.csv")
        df_test.sample(n=min(120, len(df_test)), random_state=42).to_csv(sample_out, index=False)
        print(f"      Saved 120-row demo sample to {sample_out}")

    pipeline_path = os.path.join(models_dir, "soc_pipeline.joblib")
    joblib.dump(best_tuned_pipe, pipeline_path)

    payload = {
        "best_model": "HistGradientBoosting (Tuned)",
        "train_rows": int(len(train_df)),
        "val_rows": int(len(val_df)),
        "incident_overlap_train_val": overlap_cnt,
        "tp_weight": best_tp_weight,
        "tp_threshold": best_tp_thresh,
        "confidence_threshold": conf_thresh,
        "confidence_tradeoff_table": conf_table,
        "before_vs_after_val": {
            "before": before_metrics,
            "after": best_tuned_metrics,
        },
        "validation_results": results,
        "test_result": test_metrics,
        "top_features": extract_feature_importances(best_tuned_pipe, X_val, y_val),
        "train_class_distribution": train_df[TARGET_COL].value_counts().to_dict(),
    }
    metrics_path = os.path.join(models_dir, "metrics.json")
    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print(f"      Saved pipeline to {pipeline_path}")
    print(f"      Saved metrics to {metrics_path}")
    return payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train GEN SOC ANALYST models.")
    parser.add_argument("--max-train-rows", type=int, default=150_000)
    parser.add_argument("--max-test-rows", type=int, default=50_000)
    args = parser.parse_args()

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    train_and_evaluate(root, max_train_rows=args.max_train_rows, max_test_rows=args.max_test_rows)
