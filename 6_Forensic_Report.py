import streamlit as st
import os
import hashlib

from backend.pdf_generator import generate_forensic_pdf
from backend.ledger import add_ledger_entry, load_ledger

# ==========================
# PAGE CONFIG
# ==========================
st.set_page_config(
    page_title="Forensic Report",
    layout="wide",
)

st.title("📄 Forensic Analysis Report")

# ==========================
# PIPELINE CHECK
# ==========================
if not st.session_state.get("evidence_loaded"):
    st.warning("⚠️ No forensic data available. Please complete earlier stages.")
    st.stop()

# ==========================
# LOAD DATA FROM PIPELINE
# ==========================
case_id = st.session_state.get("case_id", "CASE-023")
investigator = st.session_state.get("investigator", "Vikeeth Lobo")

# ML Results
prediction = st.session_state.get("ml_prediction", "Unknown")
confidence = int(st.session_state.get("ml_confidence", 0) * 100)

# Recon Data
source_ip = st.session_state.get("source_ip", "Unknown")
ports = st.session_state.get("ports", [])
services = st.session_state.get("services", [])
suspicious_paths = st.session_state.get("suspicious_paths", 0)
failed_ssh = st.session_state.get("failed_ssh", 0)

# MITRE & CVE Results
mitre_rows = [
    [m["Technique"], m["Name"], m["Evidence"]]
    for m in st.session_state.get("mitre_results", [])
]

cve_rows = [
    [c["Service"], c["CVE"], c["Severity"]]
    for c in st.session_state.get("cve_results", [])
]

# ==========================
# LOAD LEDGER FOR REPORT
# ==========================
ledger = load_ledger()

ledger_rows = [
    [
        str(i + 1),
        entry["timestamp"],
        entry["type"],
        entry["hash"][:12] + "..."
    ]
    for i, entry in enumerate(ledger)
]

# ==========================
# REPORT PREVIEW
# ==========================
st.subheader("🔍 Report Preview")

col1, col2 = st.columns(2)

with col1:
    st.metric("ML Classification", prediction)
    st.metric("Confidence Score", f"{confidence}%")

with col2:
    st.write("**Source IP:**", source_ip)
    st.write("**Ports Scanned:**", ", ".join(map(str, ports)) or "None")
    st.write("**Services:**", ", ".join(services) or "None")

st.divider()

# ==========================
# GENERATE PDF
# ==========================
st.subheader("📑 Generate Forensic PDF Report")

if "pdf_path" not in st.session_state:
    st.session_state.pdf_path = None

if st.button("Generate Report"):
    with st.spinner("Generating forensic report..."):
        pdf_path = generate_forensic_pdf(
            case_id=case_id,
            investigator=investigator,
            prediction=prediction,
            confidence=confidence,
            source_ip=source_ip,
            ports=ports,
            services=services,
            suspicious_paths=suspicious_paths,
            failed_ssh=failed_ssh,
            mitre_rows=mitre_rows,
            cve_rows=cve_rows,
            ledger_rows=ledger_rows,
        )

        # Hash the generated PDF
        with open(pdf_path, "rb") as f:
            pdf_hash = hashlib.sha256(f.read()).hexdigest()

        add_ledger_entry("Final Report PDF", pdf_hash)

        st.session_state.pdf_path = pdf_path
        st.success("Forensic report generated and secured successfully ✅")

# ==========================
# DOWNLOAD SECTION
# ==========================
if st.session_state.pdf_path:
    file_name = (
        f"Aethon_Forensic_Report_"
        f"{case_id[-3:]}_{investigator.replace(' ', '_')}.pdf"
    )

    with open(st.session_state.pdf_path, "rb") as f:
        st.download_button(
            label="📥 Download Forensic Report",
            data=f,
            file_name=file_name,
            mime="application/pdf",
        )

    # Optional cleanup
    if os.path.exists(st.session_state.pdf_path):
        os.remove(st.session_state.pdf_path)
        st.session_state.pdf_path = None

# ==========================
# FOOTER
# ==========================
st.caption(
    "Aethon Forensics – AI-Assisted Digital Forensics & Legal Evidence Automation (Prototype)"
)
