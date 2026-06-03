import streamlit as st
import pandas as pd
import hashlib
import json

from backend.ledger import add_ledger_entry

st.title("⚠️ CVE Correlation & MITRE ATT&CK Alignment")

st.markdown(
    "This module correlates discovered services and behaviors with known "
    "vulnerabilities (CVEs) and MITRE ATT&CK techniques to contextualize risk."
)

# -------------------------------------------------
# EVIDENCE CHECK
# -------------------------------------------------
if not st.session_state.get("evidence_loaded"):
    st.warning("⚠️ No evidence available. Please ingest evidence first.")
    st.stop()

# -------------------------------------------------
# LOAD PIPELINE DATA
# -------------------------------------------------
services = st.session_state.get("services", [])
failed_ssh = st.session_state.get("failed_ssh", 0)
suspicious_paths = st.session_state.get("suspicious_paths", 0)
ml_prediction = st.session_state.get("ml_prediction", "Unknown")

# -------------------------------------------------
# CVE MAPPING (DEMO-SAFE BUT LOGIC-DRIVEN)
# -------------------------------------------------
cve_records = []

if "HTTP" in services or "HTTPS" in services:
    cve_records.append({
        "Service": "Apache HTTP Server",
        "CVE": "CVE-2023-25690",
        "Severity": "High",
        "Description": "Request smuggling vulnerability in mod_proxy"
    })

if "SSH" in services:
    cve_records.append({
        "Service": "OpenSSH",
        "CVE": "CVE-2020-15778",
        "Severity": "Medium",
        "Description": "Command injection via scp"
    })

cve_df = pd.DataFrame(cve_records)

# -------------------------------------------------
# MITRE ATT&CK MAPPING (BEHAVIOR-BASED)
# -------------------------------------------------
mitre_records = []

if suspicious_paths > 0:
    mitre_records.append({
        "Technique": "T1595",
        "Name": "Active Scanning",
        "Evidence": "Repeated probing of sensitive or hidden web paths"
    })

if len(services) > 1:
    mitre_records.append({
        "Technique": "T1046",
        "Name": "Network Service Discovery",
        "Evidence": "Enumeration of multiple exposed services"
    })

if failed_ssh > 0:
    mitre_records.append({
        "Technique": "T1110",
        "Name": "Brute Force (Attempt)",
        "Evidence": "Multiple failed SSH authentication attempts"
    })

mitre_df = pd.DataFrame(mitre_records)

# -------------------------------------------------
# DISPLAY CVE RESULTS
# -------------------------------------------------
st.subheader("🧨 Vulnerability Correlation (CVE Mapping)")

if not cve_df.empty:
    st.table(cve_df)
else:
    st.info("No relevant CVEs identified for the observed services.")

# -------------------------------------------------
# DISPLAY MITRE ALIGNMENT
# -------------------------------------------------
st.subheader("🛡️ MITRE ATT&CK Technique Alignment")

if not mitre_df.empty:
    st.table(mitre_df)
else:
    st.info("No MITRE techniques mapped for current evidence.")

# -------------------------------------------------
# STORE FOR REPORTING
# -------------------------------------------------
st.session_state.cve_results = cve_records
st.session_state.mitre_results = mitre_records

# -------------------------------------------------
# LEDGER ENTRY (CORRELATION STAGE)
# -------------------------------------------------
correlation_result = {
    "services": services,
    "ml_prediction": ml_prediction,
    "cves": cve_records,
    "mitre": mitre_records,
}

correlation_hash = hashlib.sha256(
    json.dumps(correlation_result, sort_keys=True).encode()
).hexdigest()

add_ledger_entry("CVE & MITRE Correlation", correlation_hash)

st.success("CVE and MITRE correlations completed and recorded securely.")
