import streamlit as st
import pandas as pd

from backend.ledger import verify_ledger

# ==========================
# PAGE HEADER
# ==========================
st.set_page_config(
    page_title="Evidence Verification",
    layout="wide",
)

st.title("🔐 Evidence Verification & Integrity Ledger")

st.markdown(
    "This module verifies the integrity of all recorded forensic artifacts using "
    "cryptographic SHA-256 hashes. Each entry represents a chain-of-custody block."
)

# ==========================
# LOAD VERIFICATION RESULTS
# ==========================
results = verify_ledger()

# ==========================
# EMPTY LEDGER HANDLING
# ==========================
if not results:
    st.warning("⚠️ Integrity ledger is initialized but contains no evidence yet.")
    st.info(
        "Ingest evidence, perform analysis, or generate a forensic report "
        "to populate the ledger."
    )
    st.stop()

# ==========================
# SUMMARY STATUS
# ==========================
total_blocks = len(results)
valid_blocks = sum(1 for r in results if r["valid"])
invalid_blocks = total_blocks - valid_blocks

col1, col2, col3 = st.columns(3)
col1.metric("Total Ledger Blocks", total_blocks)
col2.metric("Verified Blocks", valid_blocks)
col3.metric("Integrity Violations", invalid_blocks)

if invalid_blocks == 0:
    st.success("✅ All evidence blocks passed integrity verification.")
else:
    st.error("❌ One or more evidence blocks failed integrity verification.")

st.divider()

# ==========================
# LEDGER TABLE VIEW
# ==========================
st.subheader("📜 Integrity Ledger Overview")

ledger_df = pd.DataFrame(
    [
        {
            "Block": r["block"],
            "Timestamp": r["timestamp"],
            "Evidence Type": r["type"],
            "Stored Hash": r["stored_hash"][:16] + "...",
            "Status": "Valid" if r["valid"] else "Tampered",
        }
        for r in results
    ]
)

st.dataframe(ledger_df, width="stretch")

st.divider()

# ==========================
# DETAILED BLOCK VIEW
# ==========================
st.subheader("📦 Detailed Block Verification")

for r in results:
    with st.expander(f"Block {r['block']} – {r['type']}"):
        st.write(f"**Timestamp:** {r['timestamp']}")
        st.write("**Stored SHA-256 Hash:**")
        st.code(r["stored_hash"], language="text")

        if r["valid"]:
            st.success("Integrity verified – hash matches original evidence.")
        else:
            st.error(
                "Integrity violation detected – stored hash does not match "
                "current evidence state."
            )

# ==========================
# TECHNICAL EXPLANATION
# ==========================
st.info(
    "Each ledger entry stores a SHA-256 hash of forensic artifacts at the time of creation. "
    "During verification, hashes are recomputed and compared to detect any tampering. "
    "This ensures evidence authenticity, integrity, and legal admissibility."
)

# ==========================
# FOOTER
# ==========================
st.caption(
    "Aethon Forensics – Chain-of-Custody Verification Module (Prototype)"
)
