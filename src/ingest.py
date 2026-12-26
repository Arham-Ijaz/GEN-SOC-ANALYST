"""
CSV ingestion and schema validation for GEN SOC ANALYST.

Validates uploaded alert CSVs before running prediction.
Never silently invents missing required columns or fake data.
"""

import pandas as pd

REQUIRED_COLUMNS = [
    "OrgId",
    "IncidentId",
    "Timestamp",
    "Category",
    "EntityType",
    "EvidenceRole",
    "DetectorId",
    "AlertTitle",
    "OSFamily",
]

RECOMMENDED_COLUMNS = [
    "MitreTechniques",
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
    "OSVersion",
    "CountryCode",
]


def validate_and_load_csv(source):
    """
    Read and validate an alert CSV (file path or UploadedFile).
    Returns (df, errors, warnings). If errors is non-empty, df is None.
    """
    errors = []
    warnings = []

    try:
        df = pd.read_csv(source, low_memory=False)
    except Exception as exc:
        return None, [f"Failed to parse CSV: {exc}"], []

    if df.empty:
        return None, ["Uploaded CSV contains 0 alert rows."], []

    missing_req = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing_req:
        errors.append(
            "Missing required column(s): " + ", ".join(missing_req)
        )
        return None, errors, warnings

    # Check Timestamp validity
    ts_parsed = pd.to_datetime(df["Timestamp"], errors="coerce", utc=True)
    bad_ts = int(ts_parsed.isna().sum())
    if bad_ts == len(df):
        errors.append("Column 'Timestamp' has no valid date/time values.")
        return None, errors, warnings
    if bad_ts > 0:
        warnings.append(f"{bad_ts} row(s) have unparseable Timestamp values.")

    # Check numeric ID columns for non-numeric corruption
    for num_col in ["OrgId", "IncidentId", "DetectorId", "AlertTitle", "OSFamily"]:
        coerced = pd.to_numeric(df[num_col], errors="coerce")
        bad_cnt = int((coerced.isna() & df[num_col].notna()).sum())
        if bad_cnt > 0:
            errors.append(
                f"Column '{num_col}' contains {bad_cnt} non-numeric value(s)."
            )

    if errors:
        return None, errors, warnings

    missing_rec = [c for c in RECOMMENDED_COLUMNS if c not in df.columns]
    if missing_rec:
        warnings.append(
            "Optional signal column(s) absent (left empty, not invented): "
            + ", ".join(missing_rec)
        )

    return df, errors, warnings
