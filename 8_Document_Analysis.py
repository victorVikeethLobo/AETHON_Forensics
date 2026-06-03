import streamlit as st
import hashlib
import re
import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from backend.ledger import add_ledger_entry, load_ledger

# ==========================
# PAGE HEADER
# ==========================
st.set_page_config(
    page_title="ML Document Analysis",
    layout="wide",
)

st.title("📄 ML Document Analysis")
st.caption("AI-assisted forensic document interpretation with integrity assurance")

# ==========================
# FILE UPLOAD
# ==========================
uploaded = st.file_uploader(
    "Upload forensic document (log / txt / csv / pdf)",
    type=["txt", "log", "csv", "pdf"]
)

# ==========================
# TEXT EXTRACTION (PROTOTYPE-SAFE)
# ==========================
def extract_text(file):
    if file.type == "application/pdf":
        return "[PDF text extraction simulated for prototype]"
    try:
        return file.read().decode("utf-8", errors="ignore")
    except Exception:
        return ""

# ==========================
# FEATURE EXTRACTION (EXPLAINABLE)
# ==========================
def extract_features(text):
    return {
        "port_scan": len(re.findall(r"port\s+\d+", text, re.I)),
        "ssh_fail": len(re.findall(r"failed\s+ssh|failed password", text, re.I)),
        "admin_access": len(re.findall(r"/admin|/login|wp-login", text, re.I)),
        "unique_ips": len(set(re.findall(r"\d+\.\d+\.\d+\.\d+", text))),
    }

# ==========================
# CACHED ML MODEL
# ==========================
@st.cache_resource
def load_model():
    X_train = [
        "port 22 scan port 80 scan failed ssh login",
        "normal user activity file access",
        "http enumeration admin login failed ssh",
    ]
    y_train = [1, 0, 1]  # 1 = malicious

    vectorizer = TfidfVectorizer()
    X_vec = vectorizer.fit_transform(X_train)

    model = LogisticRegression()
    model.fit(X_vec, y_train)

    return model, vectorizer

model, vectorizer = load_model()

# ==========================
# MAIN LOGIC
# ==========================
if uploaded:
    text = extract_text(uploaded)

    st.subheader("📄 Extracted Content (Preview)")
    st.code(text[:2000])

    features = extract_features(text)

    st.subheader("🔍 Extracted Forensic Indicators")
    st.json(features)

    vec = vectorizer.transform([text])
    prediction = model.predict(vec)[0]
    probability = model.predict_proba(vec)[0][1]

    st.subheader("🧠 ML Classification Result")

    if prediction == 1:
        verdict = "Automated Reconnaissance Document"
        st.error(f"🚨 {verdict} ({probability:.2%} confidence)")
    else:
        verdict = "Benign Document"
        st.success(f"✅ {verdict} ({1 - probability:.2%} confidence)")

    # ==========================
    # MITRE ATT&CK ALIGNMENT
    # ==========================
    st.subheader("🎯 MITRE ATT&CK Alignment")

    mitre = []
    if features["port_scan"] > 0:
        mitre.append(("T1595", "Active Scanning"))
    if features["admin_access"] > 0:
        mitre.append(("T1046", "Network Service Discovery"))
    if features["ssh_fail"] > 0:
        mitre.append(("T1110", "Brute Force Attempt"))

    if mitre:
        st.table(pd.DataFrame(mitre, columns=["Technique", "Name"]))
    else:
        st.info("No MITRE techniques detected")

    # ==========================
    # INTEGRITY HASH
    # ==========================
    file_hash = hashlib.sha256(text.encode()).hexdigest()

    st.subheader("🔐 Document Integrity Hash (SHA-256)")
    st.code(file_hash)

    # Prevent duplicate ledger entries
    existing_hashes = {e["hash"] for e in load_ledger()}
    if file_hash not in existing_hashes:
        add_ledger_entry("Uploaded Forensic Document", file_hash)
        st.success("Document hash recorded in integrity ledger")
    else:
        st.info("Document already exists in integrity ledger")

    # ==========================
    # STORE FOR REPORTING
    # ==========================
    st.session_state.document_verdict = verdict
    st.session_state.document_features = features
    st.session_state.document_mitre = mitre
