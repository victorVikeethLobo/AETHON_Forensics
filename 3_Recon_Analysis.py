# pages/3_Recon_Analysis.py

import streamlit as st
import pandas as pd
import plotly.express as px
from collections import Counter
from backend.ledger import add_ledger_entry
import hashlib
import json

# -------------------------------------------------
# PAGE HEADER
# -------------------------------------------------
st.title("🔍 Reconnaissance Analysis")

st.caption(
    "This module analyzes ingested evidence to identify reconnaissance activity, "
    "enumerated services, and scanning behavior."
)

# -------------------------------------------------
# PRE-CONDITION CHECK
# -------------------------------------------------
if not st.session_state.get("evidence_loaded"):
    st.warning("No evidence loaded yet.")
    st.info("Please ingest evidence in **Evidence Ingestion & Simulation** first.")
    st.stop()

# -------------------------------------------------
# LOAD NORMALIZED EVIDENCE
# -------------------------------------------------
ports = st.session_state.get("ports", [])
source_ip = st.session_state.get("source_ip", "Unknown")

if not ports:
    st.error("No port data available for reconnaissance analysis.")
    st.stop()

# -------------------------------------------------
# SERVICE MAPPING (FORENSIC NORMALIZATION)
# -------------------------------------------------
PORT_SERVICE_MAP = {
    22: "SSH",
    80: "HTTP",
    443: "HTTPS",
}

services = [PORT_SERVICE_MAP.get(p, "Unknown") for p in ports]

# -------------------------------------------------
# STRUCTURED TABLES
# -------------------------------------------------
st.subheader("📡 Discovered Host")
st.table(pd.DataFrame({"Source IP": [source_ip]}))

st.subheader("🔓 Open Ports & Services")

port_service_df = pd.DataFrame({
    "Port": ports,
    "Service": services
})

st.table(port_service_df)

# -------------------------------------------------
# PORT SCAN FREQUENCY
# -------------------------------------------------
st.subheader("📊 Port Scan Frequency")

port_counts = Counter(ports)
freq_df = pd.DataFrame({
    "Port": list(port_counts.keys()),
    "Frequency": list(port_counts.values())
})

bar_fig = px.bar(
    freq_df,
    x="Port",
    y="Frequency",
    title="Port Scan Frequency",
    text="Frequency"
)

st.plotly_chart(bar_fig, width="stretch")

# -------------------------------------------------
# SERVICE ENUMERATION DISTRIBUTION
# -------------------------------------------------
st.subheader("🧩 Service Enumeration Distribution")

service_counts = Counter(services)
service_df = pd.DataFrame({
    "Service": list(service_counts.keys()),
    "Count": list(service_counts.values())
})

pie_fig = px.pie(
    service_df,
    names="Service",
    values="Count",
    title="Service Distribution"
)

st.plotly_chart(pie_fig, width="stretch")

# -------------------------------------------------
# FORENSIC INTERPRETATION
# -------------------------------------------------
st.subheader("🧠 Reconnaissance Interpretation")

st.write(
    "- Multiple ports probed from a single source\n"
    "- Common administrative services targeted (SSH/HTTP/HTTPS)\n"
    "- Repeated access patterns indicate automated scanning behavior"
)

# -------------------------------------------------
# LEDGER ENTRY (CHAIN OF CUSTODY)
# -------------------------------------------------
recon_summary = {
    "source_ip": source_ip,
    "ports": ports,
    "services": services,
}

recon_hash = hashlib.sha256(
    json.dumps(recon_summary, sort_keys=True).encode()
).hexdigest()

add_ledger_entry("Reconnaissance Analysis", recon_hash)

st.success("Reconnaissance analysis completed and recorded in integrity ledger.")
