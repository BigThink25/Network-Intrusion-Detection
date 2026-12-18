import json
from pathlib import Path
import pandas as pd
import plotly.express as px
import streamlit as st
from streamlit_autorefresh import st_autorefresh

BASE_DIR = Path(__file__).resolve().parent
#ALERT_FILE = BASE_DIR / #write output jsonl file here

st.set_page_config(
    page_title="NIDS | Security Monitor",
    page_icon="🛡️",
    layout="wide"
)
st_autorefresh(interval=5000, key="alert_refresh")

def load_alerts():

    records = []
    malformed = 0
    if not ALERT_FILE.exists():
        return pd.DataFrame(), malformed
    
    with open(ALERT_FILE, "r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    records.append(record)
                else:
                    malformed += 1
            except json.JSONDecodeError:
                malformed += 1

    if not records:
        return pd.DataFrame(), malformed

    df = pd.DataFrame(records)
    expected_columns = ["time", "severity", "type","src", "dst", "dport", "score"]

    for column in expected_columns:
        if column not in df.columns:
            df[column] = None

    df["time"] = pd.to_datetime(df["time"], errors="coerce")
    df["score"] = pd.to_numeric(df["score"], errors="coerce")
    df["dport"] = pd.to_numeric(df["dport"], errors="coerce")
    df["severity"] = (df["severity"].fillna("UNKNOWN").astype(str).str.upper())
    df["type"] = df["type"].fillna("Unknown").astype(str)

    df = df.sort_values("time", ascending=False, na_position="last")
    return df, malformed


st.title("🛡️ Network Intrusion Detection System")
st.caption("Live Security Monitoring Dashboard")

df, malformed = load_alerts()

st.caption(
    f"Alert source: alerts.jsonl | "
    f"Auto-refresh: Every 5 seconds"
)

if not ALERT_FILE.exists():
    st.error("Alert file not found. Check the JSONL file path.")
    st.stop()

st.sidebar.title("Monitoring Controls")
st.sidebar.write(f"Total records: {len(df)}")

if not df.empty:
    severities = sorted(df["severity"].unique().tolist())
    selected_severities = st.sidebar.multiselect(
        "Filter by severity",
        severities,
        default=severities
    )
    search = st.sidebar.text_input("Search IP or attack type")

else:
    selected_severities = []
    search = ""

st.subheader("Security Overview")
total_alerts = len(df)

high_alerts = (
    df["severity"].isin(["HIGH", "CRITICAL"]).sum()
    if not df.empty else 0
)
unique_sources = (
    df["src"].nunique()
    if not df.empty else 0
)
average_score = (
    df["score"].mean()
    if not df.empty else 0
)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Alerts", total_alerts)
c2.metric("High / Critical Alerts", int(high_alerts))
c3.metric("Unique Source IPs", unique_sources)
c4.metric(
    "Average Detection Score",
    f"{average_score:.3f}" if pd.notna(average_score) else "N/A"
)

st.divider()


filtered = df.copy()
if not filtered.empty:
    filtered = filtered[filtered["severity"].isin(selected_severities)]

    if search:
        mask = (
            filtered["src"].astype(str).str.contains(
                search, case=False, na=False
            )
            |
            filtered["dst"].astype(str).str.contains(
                search, case=False, na=False
            )
            |
            filtered["type"].astype(str).str.contains(
                search, case=False, na=False
            )
        )

        filtered = filtered[mask]


st.subheader("Alert Analytics")

if not df.empty:
    left, right = st.columns(2)
    with left:
        severity_counts = (df["severity"].value_counts().rename_axis("Severity").reset_index(name="Count"))

        fig_severity = px.pie(
            severity_counts,
            names="Severity",
            values="Count",
            title="Alerts by Severity",
            hole=0.45
        )

        st.plotly_chart(fig_severity,use_container_width=True)

    with right:
        attack_counts = (
            df["type"].value_counts().head(10).rename_axis("Attack Type").reset_index(name="Count"))

        fig_attack = px.bar(
            attack_counts,
            x="Attack Type",
            y="Count",
            title="Most Frequently Detected Attacks"
        )

        st.plotly_chart(fig_attack,use_container_width=True)

    timed = df.dropna(subset=["time"])
    if not timed.empty:
        timeline = (timed.set_index("time").resample("1min").size().reset_index(name="Alerts"))

        fig_time = px.line(
            timeline,
            x="time",
            y="Alerts",
            title="Alert Activity Over Time",
            markers=True
        )

        st.plotly_chart(fig_time,use_container_width=True)

else:
    st.info("No alerts have been generated yet.")

st.divider()

#----------- Alert monitoring ---------------

st.subheader("🚨 Alert Monitoring")

st.caption(
    f"Showing {len(filtered)} matching alerts "
    f"out of {len(df)} total records."
)

display_columns = ["time", "severity", "type","src", "dst", "dport", "score"]

if not filtered.empty:

    st.dataframe(
        filtered[display_columns],
        use_container_width=True,
        hide_index=True
    )

else:
    st.info("No alerts match the selected filters.")


# ---------------- ALERT INVESTIGATION ----------------

st.divider()

st.subheader("🔍 Investigate an Alert")

if not filtered.empty:

    options = filtered.index.tolist()

    selected_index = st.selectbox(
        "Select an alert",
        options,
        format_func=lambda i: (
            f"{filtered.loc[i, 'severity']} | "
            f"{filtered.loc[i, 'type']} | "
            f"{filtered.loc[i, 'src']}"
        )
    )

    alert = filtered.loc[selected_index]

    a, b, c = st.columns(3)

    a.write("**Attack type**")
    a.write(alert["type"])

    b.write("**Severity**")
    b.write(alert["severity"])

    c.write("**Detection score**")
    c.write(
        f"{alert['score']:.4f}"
        if pd.notna(alert["score"]) else "N/A"
    )

    st.write("**Source IP:**", alert["src"])
    st.write("**Destination IP:**", alert["dst"])
    st.write("**Destination Port:**", alert["dport"])
    st.write("**Timestamp:**", alert["time"])

else:
    st.info("Generate alerts to investigate them here.")


st.divider()
st.caption(
    "NIDS Monitoring System | "
    "Predictions are model-generated alerts, not confirmed incidents."
)

if malformed:
    st.warning(f"{malformed} malformed JSONL records were skipped.")
