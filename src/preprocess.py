"""
Preprocessing, Feature Engineering, and EDA module for GEN SOC ANALYST.

Handles Microsoft GUIDE security alert data without data leakage:
- Streams across the ENTIRE CSV file so all time periods are sampled.
- Splits by (OrgId, IncidentId) chronologically so the same incident never
  appears in both training and validation sets.
- Drops post-triage / >95%-missing columns and raw row/incident IDs.
- Engineers time, MITRE ATT&CK, entity-presence, and train-fitted frequency features.
"""

import os
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

TARGET_COL = "IncidentGrade"
CLASS_NAMES = ["FalsePositive", "BenignPositive", "TruePositive"]

DROP_COLS = [
    "Id",
    "IncidentId",
    "AlertId",
    "OrgId",
    "Usage",              # Present only in GUIDE_Test.csv
    "ActionGrouped",      # 99.4% null & post-triage remediation action (leakage)
    "ActionGranular",     # 99.4% null & post-triage remediation action (leakage)
    "LastVerdict",        # 76.5% null & post/prior verdict metadata (leakage risk)
    "SuspicionLevel",     # 84.8% null
    "ResourceType",       # 99.9% null
    "ThreatFamily",       # 99.2% null
    "EmailClusterId",     # 99.0% null
    "AntispamDirection",  # 98.1% null
    "Roles",              # 97.7% null
]

LOW_CARD_CAT_COLS = ["Category", "EntityType", "EvidenceRole", "OSFamily"]

ENTITY_PRESENCE_COLS = [
    "DeviceId",
    "Sha256",
    "IpAddress",
    "Url",
    "AccountSid",
    "NetworkMessageId",
    "RegistryKey",
    "ApplicationId",
    "FileName",
    "FolderPath",
]

FREQ_ENCODE_COLS = [
    "DetectorId",
    "AlertTitle",
    "CountryCode",
    "OSVersion",
    "DeviceId",
    "IpAddress",
    "Sha256",
    "AccountSid",
    "FileName",
]


def load_sample_data(csv_path, max_rows=150_000, chunk_size=500_000, random_state=42):
    """
    Stream across the ENTIRE CSV file, sampling proportionally from every chunk
    so all time periods and detectors are represented, then stratify to max_rows.
    Drops rows with missing target and exact duplicates.
    """
    # Estimate per-chunk fraction based on file size (~250 bytes/row) to keep RAM bounded
    file_bytes = os.path.getsize(csv_path)
    est_total_rows = max(file_bytes / 240.0, max_rows)
    chunk_frac = min(1.0, (max_rows * 1.4) / est_total_rows)

    chunks = []
    for i, chunk in enumerate(pd.read_csv(csv_path, chunksize=chunk_size, low_memory=False)):
        if TARGET_COL in chunk.columns:
            chunk = chunk.dropna(subset=[TARGET_COL])
        if chunk_frac < 1.0 and len(chunk) > 0:
            chunk = chunk.sample(frac=chunk_frac, random_state=random_state + i)
        chunks.append(chunk)

    df = pd.concat(chunks, ignore_index=True)
    df = df.drop_duplicates().reset_index(drop=True)

    if len(df) > max_rows:
        if TARGET_COL in df.columns:
            df, _ = train_test_split(
                df,
                train_size=max_rows,
                stratify=df[TARGET_COL],
                random_state=random_state,
            )
            df = df.reset_index(drop=True)
        else:
            df = df.sample(n=max_rows, random_state=random_state).reset_index(drop=True)

    return df


def incident_time_split(df, val_fraction=0.2):
    """
    Split by (OrgId, IncidentId) chronologically using each incident's earliest
    Timestamp. Guarantees zero incident overlap between train and validation.
    """
    work = df.copy()
    work["_ts"] = pd.to_datetime(work["Timestamp"], errors="coerce", utc=True)

    if "OrgId" in work.columns and "IncidentId" in work.columns:
        work["_inc_key"] = work["OrgId"].astype(str) + "::" + work["IncidentId"].astype(str)
    elif "IncidentId" in work.columns:
        work["_inc_key"] = work["IncidentId"].astype(str)
    else:
        # Fallback to row-level time split if IncidentId is absent
        work = work.sort_values("_ts", kind="mergesort").reset_index(drop=True)
        split_idx = int(len(work) * (1.0 - val_fraction))
        return (
            work.iloc[:split_idx].drop(columns=["_ts"]).reset_index(drop=True),
            work.iloc[split_idx:].drop(columns=["_ts"]).reset_index(drop=True),
        )

    inc_times = work.groupby("_inc_key")["_ts"].min().sort_values(kind="mergesort")
    n_train_inc = int(len(inc_times) * (1.0 - val_fraction))
    train_inc_keys = set(inc_times.iloc[:n_train_inc].index)

    is_train = work["_inc_key"].isin(train_inc_keys)
    train_df = work[is_train].drop(columns=["_ts", "_inc_key"]).reset_index(drop=True)
    val_df = work[~is_train].drop(columns=["_ts", "_inc_key"]).reset_index(drop=True)
    return train_df, val_df


class GuideFeatureEngineer(BaseEstimator, TransformerMixin):
    """
    Leak-free feature engineering transformer for Microsoft GUIDE alerts.
    Learns sentinel modes and frequency maps ONLY during fit(X_train).
    """

    def __init__(self):
        self.sentinels_ = {}
        self.freq_maps_ = {}

    def fit(self, X, y=None):
        df = pd.DataFrame(X).copy()

        self.sentinels_ = {}
        for col in ENTITY_PRESENCE_COLS:
            if col in df.columns:
                mode_vals = df[col].dropna().mode()
                self.sentinels_[col] = mode_vals.iloc[0] if len(mode_vals) > 0 else -1

        self.freq_maps_ = {}
        for col in FREQ_ENCODE_COLS:
            if col in df.columns:
                vc = df[col].value_counts(dropna=True)
                self.freq_maps_[col] = np.log1p(vc).to_dict()

        return self

    def transform(self, X):
        df = pd.DataFrame(X).copy()
        out = pd.DataFrame(index=df.index)

        if "Timestamp" in df.columns:
            ts = pd.to_datetime(df["Timestamp"], errors="coerce", utc=True)
            out["hour"] = ts.dt.hour.fillna(0).astype(int)
            out["day_of_week"] = ts.dt.dayofweek.fillna(0).astype(int)
            out["is_weekend"] = (out["day_of_week"] >= 5).astype(int)
        else:
            out["hour"] = 0
            out["day_of_week"] = 0
            out["is_weekend"] = 0

        if "MitreTechniques" in df.columns:
            mitre_str = df["MitreTechniques"].fillna("").astype(str)
            out["has_mitre"] = (mitre_str.str.len() > 0).astype(int)
            out["mitre_count"] = mitre_str.apply(
                lambda s: len([t for t in s.split(";") if t.strip()]) if s else 0
            )
        else:
            out["has_mitre"] = 0
            out["mitre_count"] = 0

        signal_sum = np.zeros(len(df), dtype=int)
        for col in ENTITY_PRESENCE_COLS:
            sentinel = self.sentinels_.get(col, -1)
            if col in df.columns:
                present = (df[col].notna() & (df[col] != sentinel)).astype(int)
            else:
                present = pd.Series(0, index=df.index)
            out[f"has_{col}"] = present
            signal_sum += present.to_numpy()
        out["entity_signal_count"] = signal_sum

        for col in FREQ_ENCODE_COLS:
            fmap = self.freq_maps_.get(col, {})
            if col in df.columns:
                out[f"{col}_freq"] = df[col].map(fmap).fillna(0.0).astype(float)
            else:
                out[f"{col}_freq"] = 0.0

        for col in LOW_CARD_CAT_COLS:
            if col in df.columns:
                out[col] = df[col].fillna("Missing").astype(str)
            else:
                out[col] = "Missing"

        return out


def get_feature_lists():
    """Return lists of numeric and categorical feature names produced by GuideFeatureEngineer."""
    numeric_cols = (
        ["hour", "day_of_week", "is_weekend", "has_mitre", "mitre_count", "entity_signal_count"]
        + [f"has_{c}" for c in ENTITY_PRESENCE_COLS]
        + [f"{c}_freq" for c in FREQ_ENCODE_COLS]
    )
    cat_cols = list(LOW_CARD_CAT_COLS)
    return numeric_cols, cat_cols


def build_preprocessor(scale_numeric=True):
    """
    Build the full preprocessing Pipeline:
    GuideFeatureEngineer -> ColumnTransformer (scaling + OneHotEncoder).
    """
    numeric_cols, cat_cols = get_feature_lists()

    if scale_numeric:
        num_pipe = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ])
    else:
        num_pipe = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
        ])

    cat_pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="constant", fill_value="Missing")),
        ("ohe", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
    ])

    col_tf = ColumnTransformer(
        transformers=[
            ("num", num_pipe, numeric_cols),
            ("cat", cat_pipe, cat_cols),
        ],
        remainder="drop",
    )

    return Pipeline([
        ("features", GuideFeatureEngineer()),
        ("encode_scale", col_tf),
    ])


def generate_eda_charts(train_df, output_dir):
    """Generate 3 clear EDA charts on training data only and save to output_dir."""
    os.makedirs(output_dir, exist_ok=True)
    plt.style.use("dark_background")

    fig, ax = plt.subplots(figsize=(7, 4))
    counts = train_df[TARGET_COL].value_counts()
    colors = ["#06b6d4", "#ef4444", "#22c55e"]
    counts.plot(kind="bar", ax=ax, color=colors[: len(counts)], edgecolor="#1e293b")
    ax.set_title("Alert Class Distribution (Train Split)", fontsize=12, fontweight="bold")
    ax.set_xlabel("IncidentGrade")
    ax.set_ylabel("Alert Count")
    ax.tick_params(axis="x", rotation=0)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "eda_class_distribution.png"), dpi=140)
    plt.close(fig)

    if "Category" in train_df.columns:
        fig, ax = plt.subplots(figsize=(9, 5))
        top_cats = train_df["Category"].value_counts().head(10).index
        sub = train_df[train_df["Category"].isin(top_cats)]
        ct = pd.crosstab(sub["Category"], sub[TARGET_COL])
        ct.plot(kind="barh", stacked=True, ax=ax, colormap="coolwarm")
        ax.set_title("Top 10 Alert Categories vs IncidentGrade", fontsize=12, fontweight="bold")
        ax.set_xlabel("Alert Count")
        ax.set_ylabel("Category")
        plt.tight_layout()
        plt.savefig(os.path.join(output_dir, "eda_top_categories.png"), dpi=140)
        plt.close(fig)

    if "Timestamp" in train_df.columns:
        fig, ax = plt.subplots(figsize=(8, 4))
        hours = pd.to_datetime(train_df["Timestamp"], errors="coerce", utc=True).dt.hour
        hourly = pd.crosstab(hours, train_df[TARGET_COL])
        hourly.plot(ax=ax, linewidth=2)
        ax.set_title("Hourly Alert Volume by IncidentGrade (UTC)", fontsize=12, fontweight="bold")
        ax.set_xlabel("Hour of Day (UTC)")
        ax.set_ylabel("Alert Count")
        ax.set_xticks(range(0, 24, 2))
        plt.tight_layout()
        plt.savefig(os.path.join(output_dir, "eda_hourly_alerts.png"), dpi=140)
        plt.close(fig)
