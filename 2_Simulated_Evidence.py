# pages/2_Simulated_Evidence.py

import streamlit as st
import pandas as pd
import hashlib
import re

from backend.evidence_simulator import generate_simulated_logs
from backend.ledger import add_ledger_entry

# -------------------------------------------------
# PAGE HEADER
# -------------------------------------------------
st.header("🧪 Evidence Ingestion & Simulation")

st.caption(
    "Upload real logs or use simulated attack scenarios to demonstrate forensic analysis, "
    "classification, MITRE mapping, and evidence integrity."
)

# -------------------------------------------------
# EVIDENCE SOURCE SELECTION
# -------------------------------------------------
evidence_mode = st.radio(
    "Select Evidence Source",
    ["Simulated Attack Scenario", "Upload Log File"],
    horizontal=True
)

# -------------------------------------------------
# INITIALIZE SESSION STATE (DEFENSIVE)
# -------------------------------------------------
defaults = {
    "evidence_loaded": False,
    "source_ip": "Unknown",
    "ports": [],
    "services": [],
    "suspicious_paths": 0,
    "failed_ssh": 0,
    "simulated_data": None,
}

for k, v in defaults.items():
    if k not in st.session_state:
        st.session_state[k] = v

# -------------------------------------------------
# SAMPLE LOG DOWNLOAD (FOR TESTING / DEMO)
# -------------------------------------------------
st.markdown("### 📥 Sample Recon Log (For Testing)")

sample_log = """Dec 10 09:00:01 server sshd[10234]: Failed password for invalid user admin from 192.168.1.10 port 54321 ssh2
Dec 10 09:00:03 server sshd[10235]: Failed password for invalid user root from 192.168.1.10 port 54322 ssh2

192.168.1.10 - - [10/Dec/2025:09:00:05] "GET /admin HTTP/1.1" 404
192.168.1.10 - - [10/Dec/2025:09:00:06] "GET /wp-login.php HTTP/1.1" 401
192.168.1.10 - - [10/Dec/2025:09:00:07] "GET /hidden HTTP/1.1" 403

PORT SCAN DETECTED: source=192.168.1.10 port 22
PORT SCAN DETECTED: source=192.168.1.10 port 80
PORT SCAN DETECTED: source=192.168.1.10 port 443

Service detected: SSH
Service detected: HTTP
Service detected: HTTPS
"""

st.download_button(
    "📄 Download Sample Log File",
    sample_log,
    file_name="sample_recon.log",
    mime="text/plain"
)

st.divider()

# =================================================
# MODE 1 — SIMULATED EVIDENCE
# =================================================
if evidence_mode == "Simulated Attack Scenario":

    if st.button("🚀 Load Sample Attack Scenario"):
        data = generate_simulated_logs()
        st.session_state.simulated_data = data

        # -------------------------------
        # DERIVE SOURCE IP SAFELY
        # -------------------------------
        if data.get("web_logs"):
            st.session_state.source_ip = data["web_logs"][0].get("source_ip", "Unknown")
        elif data.get("ssh_logs"):
            st.session_state.source_ip = data["ssh_logs"][0].get("source_ip", "Unknown")
        else:
            st.session_state.source_ip = "Unknown"

        # -------------------------------
        # NORMALIZE METADATA
        # -------------------------------
        meta = data.get("metadata", {})

        st.session_state.ports = meta.get("ports", [])
        st.session_state.services = meta.get("services", [])
        st.session_state.suspicious_paths = meta.get("suspicious_paths", 0)
        st.session_state.failed_ssh = meta.get("failed_ssh", 0)

        # -------------------------------
        # HASH EVIDENCE (CHAIN OF CUSTODY)
        # -------------------------------
        evidence_hash = hashlib.sha256(str(data).encode()).hexdigest()
        add_ledger_entry("Simulated Evidence Logs", evidence_hash)

        st.session_state.evidence_loaded = True
        st.success("Simulated evidence loaded and secured in integrity ledger.")

    if st.session_state.evidence_loaded and st.session_state.simulated_data:
        data = st.session_state.simulated_data

        st.subheader("📄 Scenario Metadata")
        st.json(data.get("metadata", {}))

        st.subheader("🌐 Web Access Logs")
        st.dataframe(pd.DataFrame(data.get("web_logs", [])), width="stretch")

        st.subheader("🔐 SSH Authentication Logs")
        st.dataframe(pd.DataFrame(data.get("ssh_logs", [])), width="stretch")

# =================================================
# MODE 2 — UPLOADED LOG FILE
# =================================================
else:
    st.subheader("📤 Upload Evidence Log File")

    uploaded_file = st.file_uploader(
        "Upload log file (web / ssh / combined)",
        type=["log", "txt"]
    )

    if uploaded_file:
        log_text = uploaded_file.read().decode("utf-8", errors="ignore")

        st.subheader("📄 Uploaded Log Preview")
        st.code(log_text[:2000])

        # -------------------------------
        # PARSE LOG CONTENT
        # -------------------------------
        ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", log_text)
        ports = list(map(int, re.findall(r"port\s+(\d+)", log_text, re.I)))

        services = []
        if "ssh" in log_text.lower():
            services.append("SSH")
        if "http" in log_text.lower():
            services.append("HTTP")
        if "https" in log_text.lower():
            services.append("HTTPS")

        suspicious_paths = len(
            re.findall(r"/admin|/login|wp-login|/hidden", log_text, re.I)
        )

        failed_ssh = len(
            re.findall(r"failed password|authentication failure", log_text, re.I)
        )

        # -------------------------------
        # NORMALIZE FOR PIPELINE
        # -------------------------------
        st.session_state.source_ip = ips[0] if ips else "Unknown"
        st.session_state.ports = ports
        st.session_state.services = services
        st.session_state.suspicious_paths = suspicious_paths
        st.session_state.failed_ssh = failed_ssh

        # -------------------------------
        # HASH UPLOADED EVIDENCE
        # -------------------------------
        evidence_hash = hashlib.sha256(log_text.encode()).hexdigest()
        add_ledger_entry("Uploaded Evidence Log", evidence_hash)

        st.session_state.evidence_loaded = True

        # -------------------------------
        # STRUCTURED SUMMARY
        # -------------------------------
        st.subheader("📊 Extracted Evidence Summary")

        summary_df = pd.DataFrame(
            [
                ["Source IP", st.session_state.source_ip],
                ["Ports Detected", ", ".join(map(str, ports)) or "None"],
                ["Services", ", ".join(services) or "None"],
                ["Suspicious Paths", suspicious_paths],
                ["Failed SSH Attempts", failed_ssh],
            ],
            columns=["Indicator", "Observed Value"]
        )

        st.table(summary_df)
        st.success("Log uploaded, parsed, and secured in integrity ledger.")

    else:
        st.info("Please upload a log file to continue.")

# -------------------------------------------------
# FINAL STATUS
# -------------------------------------------------
if st.session_state.evidence_loaded:
    st.divider()
    st.success(
        "✅ Evidence ready for Recon Analysis, ML Classification, "
        "CVE Correlation, Forensic Reporting, and Integrity Verification."
    )
import streamlit as st
import pandas as pd
import hashlib
import re

from backend.evidence_simulator import generate_simulated_logs
from backend.ledger import add_ledger_entry

st.header("🧪 Evidence Ingestion & Simulation")

st.caption(
    "Upload real logs or use simulated attack scenarios to demonstrate forensic analysis, "
    "classification, MITRE mapping, and evidence integrity."
)

# -------------------------------
# SESSION STATE INITIALIZATION
# -------------------------------
for key, default in {
    "evidence_loaded": False,
    "source_ip": None,
    "ports": [],
    "services": [],
    "suspicious_paths": 0,
    "failed_ssh": 0,
    "simulated_data": None,
}.items():
    if key not in st.session_state:
        st.session_state[key] = default

# -------------------------------
# MODE SELECTION
# -------------------------------
mode = st.radio(
    "Select Evidence Source",
    ["Simulated Attack Scenario", "Upload Log File"],
    horizontal=True
)

# =================================================
# SIMULATED EVIDENCE
# =================================================
if mode == "Simulated Attack Scenario":

    if st.button("🚀 Load Sample Attack Scenario"):
        data = generate_simulated_logs()

        # Save raw data
        st.session_state.simulated_data = data

        # ✅ NORMALIZE DATA (CRITICAL FIX)
        metadata = data.get("metadata", {})

        st.session_state.ports = metadata.get("ports", [])
        st.session_state.services = metadata.get("services", [])
        st.session_state.suspicious_paths = metadata.get("suspicious_paths", 0)
        st.session_state.failed_ssh = metadata.get("failed_ssh", 0)

        # Source IP safely
        if data.get("web_logs"):
            st.session_state.source_ip = data["web_logs"][0].get("source_ip", "Unknown")
        elif data.get("ssh_logs"):
            st.session_state.source_ip = data["ssh_logs"][0].get("source_ip", "Unknown")
        else:
            st.session_state.source_ip = "Unknown"

        # Integrity hash
        evidence_hash = hashlib.sha256(str(data).encode()).hexdigest()
        add_ledger_entry("Simulated Evidence Logs", evidence_hash)

        st.session_state.evidence_loaded = True
        st.success("Simulated evidence loaded successfully.")

    if st.session_state.evidence_loaded and st.session_state.simulated_data:
        data = st.session_state.simulated_data

        st.subheader("📄 Scenario Metadata")
        st.json(data["metadata"])

        st.subheader("🌐 Web Access Logs")
        st.dataframe(pd.DataFrame(data["web_logs"]), width="stretch")

        st.subheader("🔐 SSH Authentication Logs")
        st.dataframe(pd.DataFrame(data["ssh_logs"]), width="stretch")

# =================================================
# UPLOADED LOG FILE
# =================================================
else:
    st.subheader("📤 Upload Evidence Log File")

    uploaded = st.file_uploader("Upload log file", type=["log", "txt"])

    if uploaded:
        text = uploaded.read().decode("utf-8", errors="ignore")

        st.subheader("📄 Log Preview")
        st.code(text[:2000])

        ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
        st.session_state.source_ip = ips[0] if ips else "Unknown"

        st.session_state.ports = list(map(int, re.findall(r"port\s+(\d+)", text, re.I)))

        st.session_state.services = []
        if "ssh" in text.lower():
            st.session_state.services.append("SSH")
        if "http" in text.lower():
            st.session_state.services.append("HTTP")
        if "https" in text.lower():
            st.session_state.services.append("HTTPS")

        st.session_state.suspicious_paths = len(
            re.findall(r"/admin|/login|wp-login|/hidden", text, re.I)
        )
        st.session_state.failed_ssh = len(
            re.findall(r"failed password|authentication failure", text, re.I)
        )

        h = hashlib.sha256(text.encode()).hexdigest()
        add_ledger_entry("Uploaded Evidence Log", h)

        st.session_state.evidence_loaded = True
        st.success("Log uploaded and parsed successfully.")

# -------------------------------
# READY STATUS
# -------------------------------
if st.session_state.evidence_loaded:
    st.markdown("---")
    st.success("✅ Evidence ready for Recon Analysis, ML, CVE, Reports & Verification")
