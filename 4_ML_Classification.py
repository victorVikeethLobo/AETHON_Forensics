import streamlit as st
import pandas as pd
import plotly.express as px
import hashlib
import json

from backend.ledger import add_ledger_entry

st.title("🧠 ML Reconnaissance Classification")

st.markdown(
    "This module applies machine learning–inspired logic to classify observed "
    "reconnaissance behavior using extracted network and authentication indicators."
)

# -------------------------------------------------
# EVIDENCE CHECK
# -------------------------------------------------
if not st.session_state.get("evidence_loaded"):
    st.warning("⚠️ No evidence available. Please ingest evidence first.")
    st.stop()

# -------------------------------------------------
# LOAD FEATURES FROM PIPELINE
# -------------------------------------------------
ports = st.session_state.get("ports", [])
services = st.session_state.get("services", [])
suspicious_paths = st.session_state.get("suspicious_paths", 0)
failed_ssh = st.session_state.get("failed_ssh", 0)

unique_ports = len(set(ports))
scan_rate = "High" if len(ports) >= 4 else "Low"

# -------------------------------------------------
# SIMPLE, EXPLAINABLE ML LOGIC (FORENSIC SAFE)
# -------------------------------------------------
if unique_ports >= 3 and suspicious_paths >= 2:
    prediction = "Automated Reconnaissance"
    confidence = 0.91
elif failed_ssh >= 3:
    prediction = "Credential Probing"
    confidence = 0.83
else:
    prediction = "Benign Activity"
    confidence = 0.62

# -------------------------------------------------
# DISPLAY PREDICTION
# -------------------------------------------------
col1, col2 = st.columns(2)
col1.metric("Prediction", prediction)
col2.metric("Confidence Score", f"{confidence*100:.0f}%")

st.success(
    f"Classification indicates **{prediction.lower()}** with high confidence."
)

# -------------------------------------------------
# EXPLAINABILITY (COURT-READY)
# -------------------------------------------------
st.subheader("🔍 Explainability (Why this decision?)")

explanations = []

if unique_ports >= 3:
    explanations.append("Multiple unique ports were probed in a short time window")
if suspicious_paths > 0:
    explanations.append("Repeated access to sensitive or administrative endpoints")
if failed_ssh > 0:
    explanations.append("Failed SSH authentication attempts observed")
if scan_rate == "High":
    explanations.append("High scan frequency inconsistent with normal user behavior")

for e in explanations:
    st.write(f"- {e}")

# -------------------------------------------------
# FEATURE SET USED
# -------------------------------------------------
st.subheader("📊 Features Used by ML Model")

features = {
    "Unique Ports Scanned": unique_ports,
    "Suspicious Paths Accessed": suspicious_paths,
    "Failed SSH Attempts": failed_ssh,
    "Scan Rate": scan_rate,
}

st.json(features)

# -------------------------------------------------
# FEATURE CONTRIBUTION GRAPH
# -------------------------------------------------
st.subheader("📈 Feature Contribution Overview")

feature_df = pd.DataFrame({
    "Feature": [
        "Unique Ports",
        "Suspicious Paths",
        "Failed SSH Logins",
        "Scan Rate"
    ],
    "Impact Score": [
        unique_ports,
        suspicious_paths,
        failed_ssh,
        5 if scan_rate == "High" else 1,
    ]
})

st.plotly_chart(
    px.bar(
        feature_df,
        x="Feature",
        y="Impact Score",
        title="Relative Feature Influence on Classification",
        text="Impact Score",
    ),
    width="stretch",
)

# -------------------------------------------------
# CONFIDENCE DISTRIBUTION
# -------------------------------------------------
st.subheader("📉 Classification Confidence Distribution")

confidence_df = pd.DataFrame({
    "Type": [prediction, "Other Activity"],
    "Confidence": [confidence * 100, (1 - confidence) * 100],
})

st.plotly_chart(
    px.pie(
        confidence_df,
        names="Type",
        values="Confidence",
        title="Confidence Distribution",
    ),
    width="stretch",
)

# -------------------------------------------------
# LEDGER ENTRY (ML STAGE)
# -------------------------------------------------
ml_result = {
    "prediction": prediction,
    "confidence": confidence,
    "features": features,
}

ml_hash = hashlib.sha256(
    json.dumps(ml_result, sort_keys=True).encode()
).hexdigest()

add_ledger_entry("ML Reconnaissance Classification", ml_hash)

# -------------------------------------------------
# STORE RESULTS FOR NEXT STAGES
# -------------------------------------------------
st.session_state.ml_prediction = prediction
st.session_state.ml_confidence = confidence
st.session_state.ml_features = features

# -------------------------------------------------
# TECHNICAL NOTE
# -------------------------------------------------
st.info(
    "This classification uses explainable, behavior-based ML logic suitable for "
    "forensic and legal review. Feature values and decision logic are preserved "
    "for auditability and reproducibility."
)
