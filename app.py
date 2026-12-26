"""
GEN SOC ANALYST - Local Enterprise L1 SOC Command Center
Inspired by CrowdStrike Falcon / Microsoft Sentinel / Splunk ES.
100% offline: uses local Plotly charts, system monospace fonts, and SQLite persistence.
"""

import html
import json
import os
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.db import (
    VALID_STATUSES,
    VALID_VERDICTS,
    export_feedback_df,
    find_ioc_blast_radius,
    get_decision_history,
    get_incident_alerts_df,
    get_incidents_df,
    save_analyst_decision,
    save_scored_batch,
)
from src.ingest import validate_and_load_csv
from src.predict import (
    explain_single_alert,
    get_checklist_for_category,
    load_model_and_metrics,
    predict_alerts,
)
from src.raw_log_engine import (
    DEMO_RAW_LOG_SCENARIOS,
    MITRE_TACTIC_MAP,
    analyze_raw_logs,
)

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(PROJECT_ROOT, "models")
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
DB_PATH = os.path.join(DATA_DIR, "soc_triage.db")
SAMPLE_CSV = os.path.join(DATA_DIR, "sample_alerts.csv")

# Color Palette (CrowdStrike / Sentinel Dark Obsidian)
BG_MAIN = "#04070d"
BG_CARD = "#0a111f"
BG_SUB = "#070c16"
BORDER = "#16263f"
CYAN = "#00d4ff"
RED = "#ff3355"
AMBER = "#f59e0b"
GREEN = "#10b981"
TEXT_MAIN = "#e5ecf6"
TEXT_DIM = "#8396b0"

SEV_COLORS = {
    "High": RED,
    "Medium": AMBER,
    "Low": GREEN,
    "Needs Review": CYAN,
}

st.set_page_config(
    page_title="GEN SOC ANALYST",
    layout="wide",
    initial_sidebar_state="expanded",
)

# 100% Offline Enterprise SOC CSS
st.markdown(
    f"""
    <style>
    .stApp {{
        background-color: {BG_MAIN};
        color: {TEXT_MAIN};
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    header[data-testid="stHeader"] {{
        background-color: {BG_MAIN};
        border-bottom: 1px solid #0f1a2e;
    }}
    section[data-testid="stSidebar"] {{
        background-color: {BG_SUB};
        border-right: 1px solid {BORDER};
    }}
    .block-container {{
        padding-top: 1.4rem;
        padding-bottom: 2rem;
    }}
    .mono {{
        font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
    }}
    .brand-box {{
        padding: 10px 12px;
        margin-bottom: 14px;
        border-left: 3px solid {CYAN};
        background: #0b1426;
        border-radius: 0 6px 6px 0;
    }}
    .brand-name {{
        font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
        font-size: 1.02rem;
        font-weight: 700;
        color: {CYAN};
        letter-spacing: 0.8px;
    }}
    .brand-tag {{
        font-size: 0.72rem;
        color: {TEXT_DIM};
        margin-top: 2px;
    }}
    .topbar {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding: 12px 18px;
        background: {BG_CARD};
        border: 1px solid {BORDER};
        border-top: 2px solid {CYAN};
        border-radius: 6px;
        margin-bottom: 18px;
    }}
    .topbar-title {{
        font-size: 1.25rem;
        font-weight: 700;
        color: {TEXT_MAIN};
        letter-spacing: 0.3px;
    }}
    .topbar-sub {{
        font-size: 0.8rem;
        color: {TEXT_DIM};
        margin-top: 2px;
    }}
    .kpi-card {{
        background: {BG_CARD};
        border: 1px solid {BORDER};
        border-radius: 6px;
        padding: 14px 16px;
    }}
    .kpi-label {{
        font-size: 0.72rem;
        font-weight: 600;
        letter-spacing: 0.8px;
        text-transform: uppercase;
        color: {TEXT_DIM};
    }}
    .kpi-val {{
        font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
        font-size: 1.65rem;
        font-weight: 700;
        margin-top: 4px;
        color: {TEXT_MAIN};
    }}
    .soc-card {{
        background: {BG_CARD};
        border: 1px solid {BORDER};
        border-radius: 6px;
        padding: 14px 16px;
        margin-bottom: 10px;
    }}
    .inc-row {{
        background: {BG_CARD};
        border: 1px solid {BORDER};
        border-radius: 6px;
        padding: 12px 16px;
        margin-bottom: 8px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
    }}
    .pill {{
        display: inline-block;
        padding: 2px 9px;
        border-radius: 4px;
        font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.4px;
    }}
    .pill-high {{ background: rgba(255,51,85,0.16); color: #ff5c77; border: 1px solid rgba(255,51,85,0.45); }}
    .pill-medium {{ background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.45); }}
    .pill-low {{ background: rgba(16,185,129,0.15); color: #34d399; border: 1px solid rgba(16,185,129,0.4); }}
    .pill-review {{ background: rgba(0,212,255,0.14); color: #38bdf8; border: 1px solid rgba(0,212,255,0.4); }}
    .pill-mitre {{ background: rgba(99,102,241,0.16); color: #a5b4fc; border: 1px solid rgba(99,102,241,0.4); margin: 2px 4px 2px 0; }}
    .pill-ioc {{ background: #0f1b30; color: #7dd3fc; border: 1px solid #1e3a5f; margin: 2px 4px 2px 0; }}
    .log-line {{
        font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
        font-size: 0.78rem;
        background: #03050a;
        padding: 8px 12px;
        margin-bottom: 4px;
        border-radius: 3px;
        white-space: pre-wrap;
        word-break: break-word;
        color: #cbd5e1;
    }}
    .log-high {{ border-left: 3px solid {RED}; color: #fecdd3; }}
    .log-med {{ border-left: 3px solid {AMBER}; color: #fde68a; }}
    .log-low {{ border-left: 3px solid {GREEN}; color: #94a3b8; }}
    .event-card {{
        background: #080f1c;
        border: 1px solid {BORDER};
        border-radius: 5px;
        padding: 10px 14px;
        margin-bottom: 7px;
    }}
    .stButton > button {{
        background: #0e223a;
        color: {CYAN};
        border: 1px solid rgba(0,212,255,0.55);
        font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
        font-size: 0.8rem;
        font-weight: 600;
        border-radius: 4px;
        padding: 0.38rem 0.9rem;
    }}
    .stButton > button:hover {{
        background: {CYAN};
        color: {BG_MAIN};
        border-color: {CYAN};
    }}
    div[data-testid="stSidebar"] .stRadio > div {{
        gap: 4px;
    }}
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_artifacts():
    return load_model_and_metrics(MODELS_DIR)


def ensure_initial_data(pipeline, metrics):
    """Auto-seed SQLite with both raw attack scenarios and GUIDE feed if absent."""
    incidents = get_incidents_df(DB_PATH)
    has_raw = (not incidents.empty) and bool((incidents["source_type"] == "RAW_LOG").any())
    has_guide = (not incidents.empty) and bool((incidents["source_type"] == "GUIDE_ML").any())

    if not has_raw:
        for scen_name, raw_text in DEMO_RAW_LOG_SCENARIOS.items():
            scored_raw = analyze_raw_logs(raw_text, source_name=scen_name)
            if not scored_raw.empty:
                save_scored_batch(DB_PATH, scored_raw, batch_name=scen_name)
    if not has_guide and os.path.exists(SAMPLE_CSV):
        df_in, errors, _ = validate_and_load_csv(SAMPLE_CSV)
        if not errors and df_in is not None:
            scored_guide = predict_alerts(df_in, pipeline, metrics)
            save_scored_batch(DB_PATH, scored_guide, batch_name="guide_enterprise_feed")


def sev_pill(priority):
    cls = {
        "High": "pill-high",
        "Medium": "pill-medium",
        "Low": "pill-low",
        "Needs Review": "pill-review",
    }.get(priority, "pill-review")
    return f'<span class="pill {cls}">{html.escape(str(priority).upper())}</span>'


def plot_layout(fig, height=260, title=""):
    fig.update_layout(
        title=dict(text=title, font=dict(size=13, color=TEXT_MAIN), x=0.01),
        paper_bgcolor=BG_CARD,
        plot_bgcolor=BG_CARD,
        font=dict(color=TEXT_DIM, size=11),
        height=height,
        margin=dict(l=14, r=14, t=38, b=14),
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(size=10, color=TEXT_DIM)),
    )
    fig.update_xaxes(gridcolor="#111f36", zeroline=False)
    fig.update_yaxes(gridcolor="#111f36", zeroline=False)
    return fig


def extract_ioc_tokens(ioc_series):
    tokens = []
    seen = set()
    for cell in ioc_series.dropna().astype(str):
        for part in cell.split("|"):
            if ":" in part:
                k, vals = part.split(":", 1)
                k = k.strip()
                for v in vals.split(","):
                    v = v.strip()
                    if v and v.lower() != "none" and (k, v) not in seen:
                        seen.add((k, v))
                        tokens.append((k, v))
    return tokens


def format_mitre_label(code):
    code = code.strip()
    if code in MITRE_TACTIC_MAP:
        tactic, tech = MITRE_TACTIC_MAP[code]
        return f"{code} · {tech} ({tactic})"
    return code


def render_topbar(title, subtitle, right_text=""):
    right_html = f'<div class="mono" style="font-size:0.78rem; color:{CYAN};">{html.escape(right_text)}</div>' if right_text else ""
    st.markdown(
        f"""
        <div class="topbar">
            <div>
                <div class="topbar-title">{html.escape(title)}</div>
                <div class="topbar-sub">{html.escape(subtitle)}</div>
            </div>
            {right_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_strip(incidents):
    total = len(incidents)
    high_n = int((incidents["model_priority"] == "High").sum())
    rev_n = int((incidents["needs_review"] == 1).sum())
    active_n = int(incidents["status"].isin(["In Progress", "Escalated"]).sum())
    closed_n = int((incidents["status"] == "Closed").sum())

    cols = st.columns(5)
    cards = [
        ("TOTAL INCIDENTS", f"{total:,}", TEXT_MAIN, BORDER),
        ("HIGH SEVERITY", f"{high_n:,}", RED, "rgba(255,51,85,0.45)"),
        ("NEEDS REVIEW", f"{rev_n:,}", CYAN, "rgba(0,212,255,0.4)"),
        ("ACTIVE CASES", f"{active_n:,}", AMBER, "rgba(245,158,11,0.4)"),
        ("RESOLVED / CLOSED", f"{closed_n:,}", GREEN, "rgba(16,185,129,0.4)"),
    ]
    for col, (lbl, val, color, bcol) in zip(cols, cards):
        col.markdown(
            f"""
            <div class="kpi-card" style="border-top: 2px solid {bcol};">
                <div class="kpi-label">{lbl}</div>
                <div class="kpi-val" style="color:{color};">{val}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


# =====================================================================
# PAGE 1: SOC OVERVIEW (COMMAND DASHBOARD)
# =====================================================================
def page_overview():
    incidents = get_incidents_df(DB_PATH)
    high_open = int(((incidents["model_priority"] == "High") & (incidents["status"] != "Closed")).sum()) if not incidents.empty else 0
    render_topbar(
        "SOC Command Overview",
        "Unified situational awareness across raw endpoint/network logs and enterprise alert feeds",
        f"OPEN HIGH-RISK: {high_open}",
    )

    if incidents.empty:
        st.info("No incidents loaded yet. Go to Ingest Logs to analyze raw logs or upload a CSV.")
        return

    render_kpi_strip(incidents)
    st.write("")

    # Row 1: Severity Donut + Top Categories Bar
    c1, c2 = st.columns([1, 1.45])
    with c1:
        sev_counts = incidents["model_priority"].value_counts()
        labels = list(sev_counts.index)
        vals = list(sev_counts.values)
        colors = [SEV_COLORS.get(l, CYAN) for l in labels]
        fig_donut = go.Figure(
            data=[
                go.Pie(
                    labels=labels,
                    values=vals,
                    hole=0.62,
                    marker=dict(colors=colors, line=dict(color=BG_CARD, width=2)),
                    textinfo="label+percent",
                    textfont=dict(size=11, color=TEXT_MAIN),
                )
            ]
        )
        fig_donut.add_annotation(
            text=f"<b>{len(incidents)}</b><br><span style='font-size:10px'>CASES</span>",
            showarrow=False,
            font=dict(size=18, color=TEXT_MAIN),
        )
        st.plotly_chart(plot_layout(fig_donut, 285, "Incident Severity Distribution"), use_container_width=True)

    with c2:
        cat_counts = incidents["top_category"].value_counts().head(10).sort_values()
        fig_cat = go.Figure(
            data=[
                go.Bar(
                    x=cat_counts.values,
                    y=cat_counts.index,
                    orientation="h",
                    marker=dict(color=CYAN, line=dict(width=0)),
                )
            ]
        )
        st.plotly_chart(plot_layout(fig_cat, 285, "Top Threat Categories"), use_container_width=True)

    # Row 2: MITRE ATT&CK Tactics + Risk Score Distribution
    c3, c4 = st.columns([1.25, 1])
    with c3:
        conn_alerts = []
        for _, inc in incidents.head(150).iterrows():
            adf = get_incident_alerts_df(DB_PATH, inc["org_id"], inc["incident_id"])
            for cell in adf["mitre_techniques"].dropna().astype(str):
                for t in cell.split(";"):
                    t = t.strip()
                    if t:
                        conn_alerts.append(format_mitre_label(t))
        if conn_alerts:
            ms = pd.Series(conn_alerts).value_counts().head(8).sort_values()
            fig_m = go.Figure(
                data=[
                    go.Bar(
                        x=ms.values,
                        y=ms.index,
                        orientation="h",
                        marker=dict(color="#6366f1"),
                    )
                ]
            )
            st.plotly_chart(plot_layout(fig_m, 270, "MITRE ATT&CK Techniques Detected"), use_container_width=True)
        else:
            st.info("No MITRE techniques observed yet.")

    with c4:
        fig_risk = go.Figure(
            data=[
                go.Histogram(
                    x=incidents["risk_score"],
                    nbinsx=15,
                    marker=dict(color=RED, opacity=0.85, line=dict(color=BG_MAIN, width=1)),
                )
            ]
        )
        fig_risk.update_layout(xaxis_title="Risk Score (0-100)", yaxis_title="Incidents")
        st.plotly_chart(plot_layout(fig_risk, 270, "Incident Risk Score Distribution"), use_container_width=True)

    # Priority Action Queue (Top 6 highest-risk unresolved incidents)
    st.markdown("#### Priority Cases Requiring Attention")
    top_cases = incidents[incidents["status"] != "Closed"].head(6)
    for _, r in top_cases.iterrows():
        target = r["correlation_key"] if r["correlation_key"] else f"Enterprise Case #{r['incident_id']}"
        src_tag = "RAW TELEMETRY" if r["source_type"] == "RAW_LOG" else "ENTERPRISE FEED"
        col_info, col_btn = st.columns([5.2, 1])
        with col_info:
            st.markdown(
                f"""
                <div class="inc-row" style="border-left: 3px solid {SEV_COLORS.get(r['model_priority'], CYAN)};">
                    <div>
                        {sev_pill(r['model_priority'])}
                        <span class="mono" style="margin-left:8px; color:{TEXT_MAIN}; font-weight:600;">{html.escape(str(target))}</span>
                        <span style="margin-left:10px; color:{TEXT_DIM}; font-size:0.84rem;">{html.escape(str(r['top_category']))} · {int(r['alert_count'])} alert(s) · {src_tag}</span>
                    </div>
                    <div class="mono" style="font-size:0.84rem; color:{CYAN};">
                        RISK {r['risk_score']:.0f}/100 &nbsp;|&nbsp; <span style="color:{TEXT_DIM};">{html.escape(str(r['status']))}</span>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with col_btn:
            st.write("")
            if st.button("Investigate", key=f"ov_{r['org_id']}_{r['incident_id']}"):
                st.session_state["selected_incident"] = (int(r["org_id"]), int(r["incident_id"]))
                st.session_state["nav_page"] = "Investigate"
                st.rerun()


# =====================================================================
# PAGE 2: INCIDENTS QUEUE
# =====================================================================
def page_incidents():
    incidents = get_incidents_df(DB_PATH)
    render_topbar(
        "Incident Triage Queue",
        "Correlated incidents sorted by risk score. Click any case to investigate evidence and record a decision.",
        f"{len(incidents):,} TOTAL CASES",
    )
    if incidents.empty:
        st.info("No incidents in queue. Go to Ingest Logs first.")
        return

    c1, c2, c3, c4 = st.columns([1.8, 1.1, 1.1, 1.0])
    search_q = c1.text_input("Search IP, Host, Case ID, or Category", value="").strip().lower()
    prio_f = c2.multiselect("Severity", ["High", "Needs Review", "Medium", "Low"], default=["High", "Needs Review", "Medium", "Low"])
    status_f = c3.multiselect("Status", VALID_STATUSES, default=VALID_STATUSES)
    src_f = c4.selectbox("Source", ["All Sources", "Raw Logs Only", "Enterprise Feed Only"])

    df = incidents[incidents["model_priority"].isin(prio_f) & incidents["status"].isin(status_f)].copy()
    if src_f == "Raw Logs Only":
        df = df[df["source_type"] == "RAW_LOG"]
    elif src_f == "Enterprise Feed Only":
        df = df[df["source_type"] == "GUIDE_ML"]

    if search_q:
        mask = (
            df["incident_id"].astype(str).str.contains(search_q, case=False)
            | df["correlation_key"].astype(str).str.contains(search_q, case=False)
            | df["top_category"].astype(str).str.contains(search_q, case=False)
        )
        df = df[mask]

    st.caption(f"Showing {len(df):,} of {len(incidents):,} correlated incidents")
    if df.empty:
        st.warning("No cases match your filters.")
        return

    view_mode = st.radio("View", ["Case Cards", "Compact Table"], horizontal=True, label_visibility="collapsed")
    if view_mode == "Case Cards":
        for _, r in df.head(40).iterrows():
            target = r["correlation_key"] if r["correlation_key"] else f"Case #{r['incident_id']}"
            src_label = "RAW" if r["source_type"] == "RAW_LOG" else "ML FEED"
            verdict_txt = r["analyst_verdict"] if r["analyst_verdict"] else "Pending review"
            ci, cb = st.columns([5.3, 1])
            with ci:
                st.markdown(
                    f"""
                    <div class="inc-row" style="border-left:3px solid {SEV_COLORS.get(r['model_priority'], CYAN)};">
                        <div>
                            {sev_pill(r['model_priority'])}
                            <span class="pill" style="background:#0f1d33;color:#94a3b8;border:1px solid #1e3352;margin-left:4px;">{src_label}</span>
                            <span class="mono" style="margin-left:10px;font-weight:700;color:{TEXT_MAIN};">{html.escape(str(target))}</span>
                            <span style="margin-left:10px;color:{TEXT_DIM};font-size:0.84rem;">{html.escape(str(r['top_category']))} · {int(r['alert_count'])} alert(s)</span>
                        </div>
                        <div class="mono" style="font-size:0.8rem;color:{TEXT_DIM};">
                            <span style="color:{CYAN};font-weight:700;">{r['risk_score']:.0f}/100</span> &nbsp;|&nbsp;
                            {html.escape(str(r['status']))} &nbsp;|&nbsp; {html.escape(verdict_txt)}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with cb:
                st.write("")
                if st.button("Open", key=f"q_{r['org_id']}_{r['incident_id']}"):
                    st.session_state["selected_incident"] = (int(r["org_id"]), int(r["incident_id"]))
                    st.session_state["nav_page"] = "Investigate"
                    st.rerun()
        if len(df) > 40:
            st.caption(f"Showing top 40 cases in card view. Switch to Compact Table or use Search/Filters to narrow all {len(df):,} cases.")
    else:
        clean_df = pd.DataFrame({
            "Severity": df["model_priority"],
            "Risk": df["risk_score"].round(1),
            "Source": df["source_type"].map({"RAW_LOG": "Raw Log", "GUIDE_ML": "Enterprise Feed"}).fillna("Feed"),
            "Target / Case": df.apply(lambda x: x["correlation_key"] if x["correlation_key"] else f"Case #{x['incident_id']}", axis=1),
            "Category": df["top_category"],
            "Alerts": df["alert_count"],
            "Status": df["status"],
            "Verdict": df["analyst_verdict"].replace("", "Pending"),
            "Last Seen": df["latest_timestamp"],
        })
        st.dataframe(clean_df, use_container_width=True, height=430, hide_index=True)

        opts = list(zip(df["org_id"], df["incident_id"]))
        lbls = {(o, i): f"Case #{i} ({ck or f'Org {o}'}) — {p}" for o, i, ck, p in zip(df["org_id"], df["incident_id"], df["correlation_key"], df["model_priority"])}
        pick = st.selectbox("Open Case in Investigation", opts, format_func=lambda k: lbls[k])
        if st.button("Investigate Case"):
            st.session_state["selected_incident"] = pick
            st.session_state["nav_page"] = "Investigate"
            st.rerun()


# =====================================================================
# PAGE 3: CASE INVESTIGATION WORKSPACE
# =====================================================================
def page_investigate(pipeline, metrics):
    incidents = get_incidents_df(DB_PATH)
    if incidents.empty:
        render_topbar("Case Investigation", "No active incidents found")
        st.info("Ingest raw logs or a CSV file first.")
        return

    opts = list(zip(incidents["org_id"], incidents["incident_id"]))
    default_idx = 0
    if "selected_incident" in st.session_state and st.session_state["selected_incident"] in opts:
        default_idx = opts.index(st.session_state["selected_incident"])

    sel_lbls = {
        (o, i): f"{ck if ck else f'Case #{i}'} · {cat} · {p} ({r:.0f})"
        for o, i, ck, cat, p, r in zip(
            incidents["org_id"], incidents["incident_id"], incidents["correlation_key"],
            incidents["top_category"], incidents["model_priority"], incidents["risk_score"]
        )
    }
    selected = st.selectbox("Active Case", opts, index=default_idx, format_func=lambda k: sel_lbls[k])
    st.session_state["selected_incident"] = selected
    oid, iid = selected

    inc = incidents[(incidents["org_id"] == oid) & (incidents["incident_id"] == iid)].iloc[0]
    alerts_df = get_incident_alerts_df(DB_PATH, oid, iid)
    target = inc["correlation_key"] if inc["correlation_key"] else f"Case #{iid}"

    render_topbar(
        f"Case: {target}",
        f"{inc['top_category']} · {int(inc['alert_count'])} correlated event(s) · Source: {'Raw Telemetry' if inc['source_type'] == 'RAW_LOG' else 'Enterprise Alert Feed'}",
        f"RISK {inc['risk_score']:.0f}/100 · {inc['status'].upper()}",
    )

    # Quick Action Status Bar (like CrowdStrike / Sentinel)
    qa1, qa2, qa3, qa4 = st.columns(4)
    if qa1.button("Mark In Progress", use_container_width=True):
        save_analyst_decision(DB_PATH, oid, iid, inc["analyst_verdict"] or "Needs Further Investigation", "In Progress", inc["analyst_notes"] or "Triage started")
        st.rerun()
    if qa2.button("Escalate to L2", use_container_width=True):
        save_analyst_decision(DB_PATH, oid, iid, "TruePositive", "Escalated", inc["analyst_notes"] or "Escalated to Tier-2 analyst")
        st.rerun()
    if qa3.button("Close as False Positive", use_container_width=True):
        save_analyst_decision(DB_PATH, oid, iid, "FalsePositive", "Closed", inc["analyst_notes"] or "Confirmed benign noise")
        st.rerun()
    if qa4.button("Reopen Case", use_container_width=True):
        save_analyst_decision(DB_PATH, oid, iid, inc["analyst_verdict"] or "", "New", inc["analyst_notes"] or "Reopened for review")
        st.rerun()

    st.write("")
    if inc["needs_review"] == 1:
        st.warning("This case contains low-confidence or ambiguous signals. Human analyst verification is required before closing.")

    col_left, col_right = st.columns([1.65, 1])

    with col_left:
        # Raw Log Evidence Terminal (for raw logs)
        raw_lines = alerts_df[alerts_df["raw_log"].astype(str).str.strip() != ""]
        if not raw_lines.empty:
            st.markdown("#### Raw Log Evidence")
            for _, lr in raw_lines.iterrows():
                cls = "log-high" if lr["priority"] == "High" else ("log-med" if lr["priority"] in ("Medium", "Needs Review") else "log-low")
                safe_ln = html.escape(str(lr["raw_log"]))
                st.markdown(f'<div class="log-line {cls}"><b>[{html.escape(str(lr["alert_id"]))}]</b> {safe_ln}</div>', unsafe_allow_html=True)

        # Attack Timeline
        st.markdown("#### Event Timeline")
        for _, ar in alerts_df.head(15).iterrows():
            st.markdown(
                f"""
                <div class="event-card">
                    <div style="display:flex;justify-content:space-between;align-items:center;">
                        <div>
                            {sev_pill(ar['priority'])}
                            <span style="margin-left:8px;font-weight:600;color:{TEXT_MAIN};">{html.escape(str(ar['category']))}</span>
                            <span style="margin-left:6px;color:{TEXT_DIM};font-size:0.8rem;">on {html.escape(str(ar['entity_type']))}</span>
                        </div>
                        <span class="mono" style="font-size:0.75rem;color:{TEXT_DIM};">{html.escape(str(ar['timestamp']))}</span>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        # Honest Evidence / Why Flagged
        st.markdown("#### Why This Case Was Flagged")
        top_alert = alerts_df.loc[alerts_df["prob_tp"].astype(float).idxmax()]
        if inc["source_type"] == "RAW_LOG":
            rules = []
            for cell in alerts_df["rule_reasons"].dropna().astype(str):
                for r_item in cell.split(";"):
                    r_item = r_item.strip()
                    if r_item and r_item not in rules:
                        rules.append(r_item)
            for rr in rules:
                st.markdown(f'<div class="event-card mono" style="font-size:0.8rem;color:#7dd3fc;">{html.escape(rr)}</div>', unsafe_allow_html=True)
        else:
            raw_row_df = pd.DataFrame([json.loads(top_alert["raw_json"])])
            contribs = explain_single_alert(raw_row_df, pipeline, top_alert["predicted_grade"])
            if contribs:
                cdf = pd.DataFrame(contribs).sort_values("impact")
                colors = [RED if v > 0 else GREEN for v in cdf["impact"]]
                fig_exp = go.Figure(
                    go.Bar(
                        x=cdf["impact"],
                        y=[f"{f} = {v}" for f, v in zip(cdf["feature"], cdf["value"])],
                        orientation="h",
                        marker=dict(color=colors),
                    )
                )
                fig_exp.update_layout(xaxis_title="Impact on Predicted Probability (Delta P)")
                st.plotly_chart(plot_layout(fig_exp, 260, "Local Feature Contributions"), use_container_width=True)
            else:
                st.info("No single feature shifted the predicted probability significantly.")

    with col_right:
        # Risk Gauge
        fig_g = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=float(inc["risk_score"]),
                title={"text": "Case Risk Score", "font": {"size": 13, "color": TEXT_DIM}},
                number={"font": {"color": TEXT_MAIN, "size": 30}},
                gauge={
                    "axis": {"range": [0, 100], "tickcolor": TEXT_DIM},
                    "bar": {"color": SEV_COLORS.get(inc["model_priority"], CYAN)},
                    "bgcolor": "#060b14",
                    "bordercolor": BORDER,
                    "steps": [
                        {"range": [0, 35], "color": "rgba(16,185,129,0.18)"},
                        {"range": [35, 65], "color": "rgba(245,158,11,0.18)"},
                        {"range": [65, 100], "color": "rgba(255,51,85,0.20)"},
                    ],
                },
            )
        )
        fig_g.update_layout(paper_bgcolor=BG_CARD, height=205, margin=dict(l=16, r=16, t=28, b=10))
        st.plotly_chart(fig_g, use_container_width=True)

        # Assessment Probability Split
        st.markdown("#### Assessment Confidence")
        p_tp = float(top_alert["prob_tp"])
        p_bp = float(top_alert["prob_bp"])
        p_fp = float(top_alert["prob_fp"])
        st.progress(p_tp, text=f"True Threat: {p_tp*100:.1f}%")
        st.progress(p_bp, text=f"Suspicious / Benign: {p_bp*100:.1f}%")
        st.progress(p_fp, text=f"False Positive Noise: {p_fp*100:.1f}%")

        # IOC Chips
        ioc_pairs = extract_ioc_tokens(alerts_df["extracted_iocs"])
        st.markdown("#### Extracted IOCs")
        if ioc_pairs:
            chips = "".join(
                f'<span class="pill pill-ioc">{html.escape(k)}: {html.escape(v)}</span>'
                for k, v in ioc_pairs
            )
            st.markdown(chips, unsafe_allow_html=True)
        else:
            ent_list = sorted(set(alerts_df["entity_type"].dropna().astype(str)))
            chips = "".join(f'<span class="pill pill-ioc">{html.escape(e)}</span>' for e in ent_list)
            st.markdown(chips or '<span style="color:#64748b;">No IOCs extracted</span>', unsafe_allow_html=True)

        # MITRE ATT&CK Chips
        mitre_codes = sorted({
            t.strip()
            for cell in alerts_df["mitre_techniques"].dropna().astype(str)
            for t in cell.split(";")
            if t.strip()
        })
        st.markdown("#### MITRE ATT&CK")
        if mitre_codes:
            mchips = "".join(
                f'<span class="pill pill-mitre">{html.escape(format_mitre_label(m))}</span>'
                for m in mitre_codes
            )
            st.markdown(mchips, unsafe_allow_html=True)
        else:
            st.caption("No ATT&CK techniques mapped on this case.")

        # Blast Radius
        ioc_values = [v for _, v in ioc_pairs]
        if ioc_values:
            blast_df = find_ioc_blast_radius(DB_PATH, ioc_values, oid, iid)
            st.markdown("#### IOC Blast Radius")
            if blast_df.empty:
                st.caption("Isolated: no other incidents share these IOCs.")
            else:
                st.warning(f"Shared across {blast_df['incident_id'].nunique()} other incident(s).")
                st.dataframe(
                    blast_df[["incident_id", "matched_ioc", "priority", "category"]].drop_duplicates(),
                    use_container_width=True,
                    hide_index=True,
                    height=130,
                )

    st.markdown("---")
    b1, b2 = st.columns([1, 1.35])
    with b1:
        st.markdown(f"#### L1 Playbook Checklist ({inc['top_category']})")
        for item in get_checklist_for_category(inc["top_category"]):
            st.checkbox(item, key=f"chk_{oid}_{iid}_{item[:24]}")

        with st.expander("Copyable L2 Escalation Ticket"):
            ticket = (
                f"CASE: {target} (ID {oid}:{iid})\n"
                f"SEVERITY: {inc['model_priority']} | RISK SCORE: {inc['risk_score']:.0f}/100\n"
                f"CATEGORY: {inc['top_category']} | ALERTS: {int(inc['alert_count'])}\n"
                f"MITRE: {', '.join(mitre_codes) if mitre_codes else 'None'}\n"
                f"IOCs: {', '.join(f'{k}={v}' for k, v in ioc_pairs) if ioc_pairs else 'See event timeline'}\n"
                f"STATUS: {inc['status']} | VERDICT: {inc['analyst_verdict'] or 'Pending'}\n"
                f"NOTES: {inc['analyst_notes'] or 'None'}"
            )
            st.code(ticket, language=None)

    with b2:
        st.markdown("#### Record Analyst Decision")
        with st.form("decision_form"):
            fc1, fc2 = st.columns(2)
            cur_v = inc["analyst_verdict"] if inc["analyst_verdict"] in VALID_VERDICTS else VALID_VERDICTS[0]
            cur_s = inc["status"] if inc["status"] in VALID_STATUSES else "In Progress"
            verdict = fc1.selectbox("Final Verdict", VALID_VERDICTS, index=VALID_VERDICTS.index(cur_v))
            status = fc2.selectbox("Case Status", VALID_STATUSES, index=VALID_STATUSES.index(cur_s))
            notes = st.text_area("Investigation Notes", value=inc["analyst_notes"] or "", height=100)
            if st.form_submit_button("Save Decision to Audit Log"):
                save_analyst_decision(DB_PATH, oid, iid, verdict, status, notes)
                st.success("Decision recorded in local SQLite audit log.")
                st.rerun()

        hist = get_decision_history(DB_PATH, oid, iid)
        if not hist.empty:
            st.markdown("#### Audit History")
            st.dataframe(
                hist[["decided_at", "verdict", "status", "notes"]].rename(columns={
                    "decided_at": "Timestamp", "verdict": "Verdict", "status": "Status", "notes": "Notes"
                }),
                use_container_width=True,
                hide_index=True,
                height=150,
            )


# =====================================================================
# PAGE 4: INGEST LOGS
# =====================================================================
def page_ingest(pipeline, metrics):
    render_topbar(
        "Live Log & Telemetry Ingestion",
        "Analyze raw SSH/Syslog, Nginx/Apache, Firewall KV, Windows/Sysmon JSON, or GUIDE alert CSVs",
    )
    mode = st.radio("Input Method", ["Paste Raw Logs", "Upload File (.log, .txt, .json, .csv)"], horizontal=True)

    if mode == "Paste Raw Logs":
        c1, c2 = st.columns([1.4, 1.6])
        preset = c1.selectbox("Load Sample Attack Scenario", ["Blank"] + list(DEMO_RAW_LOG_SCENARIOS.keys()))
        batch = c2.text_input("Batch Tag", value="live_paste")
        raw_text = st.text_area(
            "Paste raw security logs (one event per line):",
            value=DEMO_RAW_LOG_SCENARIOS.get(preset, ""),
            height=200,
        )
        if st.button("Scan Logs"):
            if not raw_text.strip():
                st.warning("Paste at least one log line first.")
            else:
                st.session_state["scan_preview"] = analyze_raw_logs(raw_text, source_name=batch or "live_paste")
                st.session_state["scan_batch"] = batch or "live_paste"

        if "scan_preview" in st.session_state and not st.session_state["scan_preview"].empty:
            sc = st.session_state["scan_preview"]
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Events Parsed", len(sc))
            m2.metric("Correlated Cases", int(sc["IncidentId"].nunique()))
            m3.metric("High Threat", int((sc["Priority"] == "High").sum()))
            m4.metric("Needs Review", int((sc["Priority"] == "Needs Review").sum()))

            for _, r in sc.iterrows():
                cls = "log-high" if r["Priority"] == "High" else ("log-med" if r["Priority"] in ("Medium", "Needs Review") else "log-low")
                st.markdown(
                    f"""
                    <div class="log-line {cls}">
                        {sev_pill(r['Priority'])} <b>[{html.escape(str(r['LogFormat']))}]</b>
                        {html.escape(str(r['Category']))} | Key: {html.escape(str(r['CorrelationKey']))}<br/>
                        <span style="color:#94a3b8;">{html.escape(str(r['RawLog']))}</span>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            if st.button("Push Cases to Incident Queue"):
                save_scored_batch(DB_PATH, sc, batch_name=st.session_state.get("scan_batch", "live_paste"))
                st.success(f"Added {len(sc)} events to the Incident Queue.")
                del st.session_state["scan_preview"]
    else:
        uploaded = st.file_uploader("Upload Raw Logs or GUIDE CSV", type=["log", "txt", "json", "jsonl", "csv"])
        batch = st.text_input("Batch Tag", value="file_upload")
        if uploaded is not None and st.button("Ingest & Score File"):
            if uploaded.name.lower().endswith(".csv"):
                df_in, errors, warnings = validate_and_load_csv(uploaded)
                if errors:
                    for e in errors:
                        st.error(e)
                else:
                    for w in warnings:
                        st.warning(w)
                    scored = predict_alerts(df_in, pipeline, metrics)
                    save_scored_batch(DB_PATH, scored, batch_name=batch or uploaded.name)
                    st.success(f"Scored and queued {len(scored):,} alerts.")
            else:
                text = uploaded.read().decode("utf-8", errors="replace")
                scored = analyze_raw_logs(text, source_name=batch or uploaded.name)
                if scored.empty:
                    st.warning("No valid log lines found in file.")
                else:
                    save_scored_batch(DB_PATH, scored, batch_name=batch or uploaded.name)
                    st.success(f"Parsed and queued {len(scored):,} raw log events.")


# =====================================================================
# PAGE 5: REPORTS & EXPORTS
# =====================================================================
def page_reports():
    incidents = get_incidents_df(DB_PATH)
    render_topbar("Reports & Exports", "Shift summaries, per-case briefs, and retraining feedback exports")
    if incidents.empty:
        st.info("No incident data available yet.")
        return

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### Queue Export")
        st.download_button(
            "Download Full Incident Queue (CSV)",
            data=incidents.to_csv(index=False).encode("utf-8"),
            file_name="gen_soc_incident_queue.csv",
            mime="text/csv",
        )
    with c2:
        st.markdown("#### Retraining Feedback Export")
        fb = export_feedback_df(DB_PATH)
        if fb.empty:
            st.caption("Save analyst verdicts on any case to generate a retraining feedback CSV.")
        else:
            st.download_button(
                f"Download Analyst Feedback CSV ({len(fb)} rows)",
                data=fb.to_csv(index=False).encode("utf-8"),
                file_name="gen_soc_analyst_feedback.csv",
                mime="text/csv",
            )

    st.markdown("---")
    opts = list(zip(incidents["org_id"], incidents["incident_id"]))
    sel = st.selectbox("Per-Incident Report", opts, format_func=lambda k: f"Case #{k[1]} (Org {k[0]})")
    oid, iid = sel
    inc = incidents[(incidents["org_id"] == oid) & (incidents["incident_id"] == iid)].iloc[0]
    md = (
        f"# GEN SOC ANALYST — Case Report\n"
        f"- **Case**: `{inc['correlation_key'] or f'Case #{iid}'}` ({oid}:{iid})\n"
        f"- **Priority / Risk**: {inc['model_priority']} ({inc['risk_score']:.1f}/100)\n"
        f"- **Status**: {inc['status']}\n"
        f"- **Analyst Verdict**: {inc['analyst_verdict'] or 'Pending'}\n"
        f"- **Notes**: {inc['analyst_notes'] or 'None'}\n"
        f"- **Category**: {inc['top_category']} | **Alerts**: {int(inc['alert_count'])}\n"
    )
    st.markdown(f'<div class="soc-card mono" style="font-size:0.84rem;">{html.escape(md).replace(chr(10), "<br/>")}</div>', unsafe_allow_html=True)
    st.download_button("Download Case Report (.md)", data=md.encode("utf-8"), file_name=f"case_{oid}_{iid}.md", mime="text/markdown")


# =====================================================================
# PAGE 6: ENGINE SPECS (Tucked cleanly at bottom of sidebar for viva)
# =====================================================================
def page_engine_info(metrics):
    render_topbar("Engine Specifications", "Offline ML validation benchmarks and threshold calibration (Viva reference)")
    if not metrics:
        st.warning("No metrics.json found.")
        return

    val_rows = metrics.get("validation_results", [])
    if val_rows:
        vdf = pd.DataFrame(val_rows)
        fig = go.Figure()
        fig.add_trace(go.Bar(name="Macro F1", x=vdf["model"], y=vdf["f1_macro"], marker_color=CYAN))
        fig.add_trace(go.Bar(name="TP Recall", x=vdf["model"], y=vdf["recall_true_positive"], marker_color=RED))
        fig.add_trace(go.Bar(name="PR-AUC", x=vdf["model"], y=vdf["pr_auc_macro"], marker_color=GREEN))
        fig.update_layout(barmode="group")
        st.plotly_chart(plot_layout(fig, 310, "Validation Model Comparison (Zero Incident Overlap)"), use_container_width=True)

    test_res = metrics.get("test_result")
    if test_res:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Test Macro F1", f"{test_res['f1_macro']:.4f}")
        c2.metric("Test TP Recall", f"{test_res['recall_true_positive']:.4f}")
        c3.metric("Test PR-AUC", f"{test_res['pr_auc_macro']:.4f}")
        c4.metric("Test TP FPR", f"{test_res['fpr_true_positive']:.4f}")

    tradeoff = metrics.get("confidence_tradeoff_table", [])
    if tradeoff:
        st.markdown("#### Confidence Threshold Trade-off ('Needs Review' Gate)")
        st.dataframe(pd.DataFrame(tradeoff), use_container_width=True, hide_index=True)


def main():
    pipeline_path = os.path.join(MODELS_DIR, "soc_pipeline.joblib")
    if not os.path.exists(pipeline_path):
        st.error("Saved model not found at `models/soc_pipeline.joblib`. Run `python src/train.py` first.")
        st.stop()

    pipeline, metrics = get_artifacts()
    ensure_initial_data(pipeline, metrics)

    st.sidebar.markdown(
        """
        <div class="brand-box">
            <div class="brand-name">GEN SOC ANALYST</div>
            <div class="brand-tag">L1 THREAT TRIAGE PLATFORM</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    pages = ["Overview", "Incidents", "Investigate", "Ingest Logs", "Reports"]
    nav_all = pages + ["Engine Info"]
    cur = st.session_state.get("nav_page", "Overview")
    if cur not in nav_all:
        cur = "Overview"

    choice = st.sidebar.radio("WORKSPACE", nav_all, index=nav_all.index(cur))
    st.session_state["nav_page"] = choice

    st.sidebar.markdown("---")
    inc_cnt = len(get_incidents_df(DB_PATH))
    st.sidebar.caption(f"Local SQLite: {inc_cnt} correlated cases")
    st.sidebar.caption("Mode: Offline · Human-in-the-loop")

    if choice == "Overview":
        page_overview()
    elif choice == "Incidents":
        page_incidents()
    elif choice == "Investigate":
        page_investigate(pipeline, metrics)
    elif choice == "Ingest Logs":
        page_ingest(pipeline, metrics)
    elif choice == "Reports":
        page_reports()
    elif choice == "Engine Info":
        page_engine_info(metrics)


if __name__ == "__main__":
    main()
