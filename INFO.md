# GEN SOC ANALYST — Project Guide & Viva Notes (Simple Hinglish)

## 1. Dataset Overview & Problem Statement

### Problem Statement
L1 SOC (Security Operations Center) analysts ko roz hazaaron alerts aur raw logs milte hain, jisme kaafi `FalsePositive` aur `BenignPositive` noise hoti hai. **GEN SOC ANALYST** ek fully-local, offline SOC Command Center hai jo do tarah ke inputs handle karta hai:
1. **Real Raw Logs (`src/raw_log_engine.py`)**: Pasted ya uploaded SSH/Syslog, Web/Nginx, Firewall KV, aur Windows/PowerShell JSON logs ko parse karke IOCs (Public/Private IP, URL, Hash, User, Host, Port), MITRE ATT&CK tags aur burst correlation nikalta hai.
2. **Structured GUIDE CSVs (`src/ingest.py` + `src/predict.py`)**: Trained `HistGradientBoosting` ML pipeline se score karta hai aur low-confidence cases (`< 0.60`) ko **`Needs Review`** mark karta hai.

Dono streams ek hi SQLite Incident Queue (`data/soc_triage.db`) me save hoti hain jahan analyst case investigate karke, IOC blast radius dekh kar, L2 Escalation Brief bana kar decision save karta hai.

### Dataset Overview (Microsoft GUIDE)
`data/` folder me 3 files hain:
1. **`GUIDE_Train.csv`** (~2.31 GB, **9,516,837 rows**, **45 columns**): `BenignPositive` 43.20%, `TruePositive` 34.91%, `FalsePositive` 21.35%, `NaN` 0.54%.
2. **`GUIDE_Test.csv`** (~1.04 GB, **4,147,992 rows**, **46 columns** with `Usage`): `BenignPositive` 42.26%, `TruePositive` 35.98%, `FalsePositive` 21.76%.
3. **`GUIDE_Test_Queue_Rankings.csv`** (~0.13 MB, **9,980 rows**, **3 columns**): Incident queue ranks (model training me use nahi hota).

---

## 2. Har Column Ki Table (All Columns: Meaning, Used/Dropped, Action & Why)

| # | Column Name | Meaning | Used / Dropped | Action & Why |
|---|---|---|---|---|
| 1 | `Id` | Row record ID | **Dropped** | Pure identifier, memorization risk. |
| 2 | `OrgId` | Tenant / organization ID | **Dropped from model / Used in DB** | Model features se drop kiya taaki tenant memorization na ho; SQLite me `(OrgId, IncidentId)` grouping ke liye use hota hai. |
| 3 | `IncidentId` | Incident group ID | **Dropped from model / Used in Split & DB** | **Leakage fix**: same incident train aur val dono me na aaye isliye chronological incident split me use hua, aur UI queue grouping ke liye. Model features se drop kiya. |
| 4 | `AlertId` | Alert ID | **Dropped from model / Shown in UI** | High-cardinality ID; timeline display ke liye rakha gaya. |
| 5 | `Timestamp` | Alert UTC timestamp | **Used** | Incident-grouped chronological split ke liye + `hour`, `day_of_week`, `is_weekend` features. |
| 6 | `DetectorId` | Triggering detector ID | **Used** | Train-only `log1p` frequency encoding (`DetectorId_freq`). |
| 7 | `AlertTitle` | Anonymized alert title code | **Used** | Train-only `log1p` frequency encoding (`AlertTitle_freq`). |
| 8 | `Category` | Attack category | **Used** | Low-cardinality categorical → `OneHotEncoder`. |
| 9 | `MitreTechniques` | Semicolon-separated MITRE IDs (57.5% null) | **Used** | `has_mitre` (0/1) aur `mitre_count` features; Investigation page par list dikhti hai. |
| 10 | `IncidentGrade` | **Target** (`FalsePositive`, `BenignPositive`, `TruePositive`) | **Target** | 0.54% null rows drop kiye. |
| 11 | `ActionGrouped` | Post-triage action (99.4% null) | **Dropped** | **Data leakage** + extreme sparsity. |
| 12 | `ActionGranular` | Detailed post-triage action (99.4% null) | **Dropped** | **Data leakage** + extreme sparsity. |
| 13 | `EntityType` | Entity type (`User`, `Ip`, `Machine`, etc.) | **Used** | `OneHotEncoder`. |
| 14 | `EvidenceRole` | `Impacted` / `Related` | **Used** | `OneHotEncoder`. |
| 15 | `DeviceId` | Anonymized device ID | **Used** | `has_DeviceId` (non-sentinel) + `DeviceId_freq`. |
| 16 | `Sha256` | Anonymized file hash ID | **Used** | `has_Sha256` (non-sentinel) + `Sha256_freq`. |
| 17 | `IpAddress` | Anonymized IP ID | **Used** | `has_IpAddress` (non-sentinel) + `IpAddress_freq`. |
| 18 | `Url` | Anonymized URL ID | **Used** | `has_Url` (non-sentinel). |
| 19 | `AccountSid` | Anonymized user SID | **Used** | `has_AccountSid` (non-sentinel) + `AccountSid_freq`. |
| 20 | `AccountUpn` | User principal name ID | **Dropped** | `AccountSid` ke saath redundant. |
| 21 | `AccountObjectId` | AAD object ID | **Dropped** | `AccountSid` ke saath redundant. |
| 22 | `AccountName` | Account name ID | **Dropped** | `AccountSid` ke saath redundant. |
| 23 | `DeviceName` | Device name ID | **Dropped** | `DeviceId` ke saath redundant. |
| 24 | `NetworkMessageId` | Email message ID | **Used** | `has_NetworkMessageId` (non-sentinel). |
| 25 | `EmailClusterId` | Email cluster ID (99.0% null) | **Dropped** | 99.0% missing. |
| 26 | `RegistryKey` | Registry key ID | **Used** | `has_RegistryKey` (non-sentinel). |
| 27 | `RegistryValueName` | Registry value name | **Dropped** | `RegistryKey` se redundant. |
| 28 | `RegistryValueData` | Registry value data | **Dropped** | `RegistryKey` se redundant. |
| 29 | `ApplicationId` | Application ID | **Used** | `has_ApplicationId` (non-sentinel). |
| 30 | `ApplicationName` | Application name | **Dropped** | `ApplicationId` se redundant. |
| 31 | `OAuthApplicationId` | OAuth app ID | **Dropped** | Mostly sentinel. |
| 32 | `ThreatFamily` | Malware family (99.2% null) | **Dropped** | 99.2% missing. |
| 33 | `FileName` | File name ID | **Used** | `has_FileName` (non-sentinel) + `FileName_freq`. |
| 34 | `FolderPath` | Folder path ID | **Used** | `has_FolderPath` (non-sentinel). |
| 35 | `ResourceIdName` | Cloud resource ID | **Dropped** | Low signal / mostly sentinel. |
| 36 | `ResourceType` | Cloud resource type (99.9% null) | **Dropped** | 99.9% missing. |
| 37 | `Roles` | Entity roles (97.7% null) | **Dropped** | 97.7% missing. |
| 38 | `OSFamily` | OS family code | **Used** | `OneHotEncoder`. |
| 39 | `OSVersion` | OS version code | **Used** | `OSVersion_freq` (train-only). |
| 40 | `AntispamDirection` | Email direction (98.1% null) | **Dropped** | 98.1% missing. |
| 41 | `SuspicionLevel` | Prior suspicion (84.8% null) | **Dropped** | 84.8% missing + leakage risk. |
| 42 | `LastVerdict` | Prior verdict (76.5% null) | **Dropped** | 76.5% missing + leakage risk. |
| 43 | `CountryCode` | Country code | **Used** | `CountryCode_freq` (train-only). |
| 44 | `State` | State code | **Dropped** | `CountryCode` se redundant. |
| 45 | `City` | City code | **Dropped** | `CountryCode` se redundant. |
| 46 | `Usage` | `Public`/`Private` (sirf Test CSV me) | **Dropped** | Train data me exist nahi karta. |
| 47 | `QueueRank` | Test queue rank | **Not Used** | Alag ranking file me hai. |

---

## 3. Data Science & Engineering Techniques Applied

1. **Full-File Chunked Sampling (`src/preprocess.py`)**: Poori 9.5M-row `GUIDE_Train.csv` ke har chunk se proportional sample liya gaya (sirf starting rows nahi), taaki saare time periods aur detectors cover hon.
2. **Leak-Free Incident-Grouped Time Split (`src/preprocess.py`)**: Pehle row-level time split me 143 incidents (~10.4% validation rows) overlap ho rahe the. Ab `(OrgId, IncidentId)` ki earliest timestamp se incidents sort karke 80/20 split hota hai → **0 incident overlap** (`train=130,885 rows / 59,203 incidents`, `val=19,115 rows / 14,801 incidents`).
3. **Sentinel-Aware & Train-Only Features (`src/preprocess.py`)**: `GuideFeatureEngineer` sirf `X_train` par mode (sentinel) aur frequency counts seekhta hai.
4. **Honest Local Explanations (`src/predict.py`)**: `explain_single_alert()` har active feature ko neutralize karke model ki predicted probability me actual change (`Delta P`) measure karta hai.
5. **Strict CSV Validation & SQLite Persistence (`src/ingest.py`, `src/db.py`)**: Missing/corrupt columns par clear error milta hai (fake data invent nahi hota). Analyst verdicts, notes, aur status (`New`, `In Progress`, `Escalated`, `Closed`) `data/soc_triage.db` me history ke saath save hote hain.

---

## 4. Models Tried, Before vs After Tuning & Confidence Threshold

### Validation Set (19,115 rows, 0 Incident Overlap)
| Model | Macro F1 | TP Recall | PR-AUC | TP FPR |
|---|---:|---:|---:|---:|
| Baseline (Dummy) | 0.2337 | 0.0000 | 0.3333 | 0.0000 |
| Logistic Regression | 0.3797 | 0.2817 | 0.4175 | 0.2460 |
| Decision Tree | 0.5337 | 0.4025 | 0.6530 | 0.1544 |
| Random Forest | 0.5224 | 0.3353 | 0.5796 | 0.1569 |
| HistGradientBoosting (Before) | 0.5873 | 0.4320 | 0.6925 | 0.1491 |
| **HistGradientBoosting (Tuned - Selected)** | **0.5816** | **0.4384** | **0.6925** | **0.1537** |

- **Before vs After Tuning**: Validation par `max_iter=220, max_leaf_nodes=95, min_samples_leaf=30` tune karne se `TruePositive` recall `0.4320` se badhkar **`0.4384`** hua (`TP FPR` `0.1491` → `0.1537`).
- **Untouched `GUIDE_Test.csv` (50,000 rows)**: Macro F1 = **`0.7439`**, TP Recall = **`0.7252`**, PR-AUC = **`0.8559`**, TP FPR = **`0.0815`**.

### Confidence Threshold Trade-off (`Needs Review` Gate on Validation)
| Threshold | Confident Coverage | Needs Review % | Accuracy (When Confident) | TP Recall (When Confident) |
|---:|---:|---:|---:|---:|
| 0.50 | 77.25% | 22.75% | 71.56% | 51.14% |
| 0.55 | 65.50% | 34.50% | 74.52% | 57.09% |
| **0.60 (Selected)** | **53.46%** | **46.54%** | **78.40%** | **67.98%** |
| 0.65 | 46.24% | 53.76% | 81.48% | 76.46% |
| 0.70 | 41.08% | 58.92% | 84.20% | 83.38% |

**Trade-off**: `0.60` par confident predictions ki accuracy `78.40%` aur TP recall `67.98%` ho jaati hai, jabki `46.54%` uncertain alerts ko human review ke liye `Needs Review` mark kiya jaata hai.

### Models NOT Used
- **Deep Learning / LLMs**: Tabular alerts par gradient boosting fast aur explainable hai; LLM har alert par slow aur non-deterministic hota.

---

## 5. Limitations
1. 150,000-row sample par trained hai (poori 9.5M rows par nahi).
2. Entity IDs anonymized integers hain, toh external Threat Intel (VirusTotal/GeoIP) nahi lag sakti.
3. Model single alert score karta hai; incident-level risk SQLite aggregation se banta hai.
4. `Needs Review` alerts par human analyst ka decision zaroori hai.

---

## 6. 20 Likely Viva Questions & Short Answers

1. **Q: Project ka core workflow kya hai?**
   A: Import CSV → Validate columns → Incident-grouped Queue → Investigate → Save Analyst Decision (SQLite) → Reports & Feedback Export.
2. **Q: Aapne data leakage kaise pakda aur fix kiya?**
   A: Pehle row-level time split me 143 incidents train aur val dono me aa rahe the. Humne `incident_time_split()` banaya jisse `(OrgId, IncidentId)` overlap `0` ho gaya.
3. **Q: Full-file sampling kyun zaroori thi?**
   A: Sirf shuru ki rows lene se baad ke mahino ke alerts miss hote; ab `load_sample_data()` poori 9.5M-row file ke har chunk se sample leta hai.
4. **Q: Manual Single Alert form kyun hataya?**
   A: Manual form me missing columns ke liye invented/default values model ko jaati thin, jo SOC triage ke liye realistic nahi hai.
5. **Q: `Needs Review` state kya karta hai?**
   A: Agar model confidence `< 0.60` ho, toh alert ko `Needs Review` flag milta hai taaki L1 analyst human judgment use kare.
6. **Q: Kya model khud koi host isolate ya alert close karta hai?**
   A: Nahi. Human-in-the-loop design hai; sirf analyst hi status `Closed` ya `Escalated` set karta hai.
7. **Q: Confidence threshold `0.60` kaise choose hua?**
   A: Validation data par trade-off table dekha gaya — `0.60` par confident accuracy `78.40%` aur TP recall `67.98%` milti hai.
8. **Q: Investigation page par "honest reasons" kaise calculate hote hain?**
   A: `explain_single_alert()` har active feature ko neutralize karke dekhta hai ki predicted probability me kitna `Delta P` change aaya.
9. **Q: SQLite database me kya-kya save hota hai?**
   A: `alerts` table, `incidents` queue table (status, verdict, notes), aur append-only `decision_history` audit log.
10. **Q: Feedback export ka kya use hai?**
    A: Analyst ke human verdicts ko `gen_soc_analyst_feedback.csv` me export karke future model retraining me use kar sakte hain.
11. **Q: Agar uploaded CSV me columns missing hon toh kya hota hai?**
    A: `src/ingest.py` clear error message dikhata hai aur invalid data ko score nahi karta.
12. **Q: Incident risk score kaise calculate hota hai?**
    A: Incident ke sabhi alerts me maximum `P(TruePositive) * 100` plus multi-alert bonus (capped at `100`).
13. **Q: Accuracy akeli kyun kaafi nahi hai?**
    A: `DummyClassifier` bhi `51%` accuracy la sakta hai jabki `TruePositive` recall `0%` hota hai.
14. **Q: PR-AUC aur FPR kyun track kiye?**
    A: PR-AUC imbalance me sahi picture deta hai, aur `TP FPR` batata hai ki kitne false alarms High priority ban rahe hain.
15. **Q: `ActionGrouped` aur `ActionGranular` kyun drop kiye?**
    A: Ye 99.4% null hain aur post-incident remediation actions dikhate hain (data leakage).
16. **Q: `GuideFeatureEngineer` leakage kaise rokta hai?**
    A: Sentinel modes aur frequency counts sirf `fit(X_train)` par seekhe jaate hain.
17. **Q: UI completely offline kaise chalti hai?**
    A: External Google Fonts aur CDNs hata diye gaye hain; sab kuch local Python, SQLite aur Streamlit par chalta hai.
18. **Q: `run.bat` aur `run.sh` kya check karte hain?**
    A: Python aur `data/GUIDE_Train.csv` ki presence check karte hain; missing hone par clear error dekar stop hote hain.
19. **Q: Unit tests kya verify karte hain?**
    A: `tests/test_soc.py` CSV validation errors, prediction + `Needs Review` gating, local explanations, aur SQLite decision history test karta hai.
20. **Q: Future me live SIEM kaise integrate hoga?**
    A: UI (`app.py`), DB (`src/db.py`), ingestion (`src/ingest.py`), aur ML (`src/predict.py`) alag modules hain, isliye FastAPI ya SIEM consumer easily plug-in ho sakta hai.
