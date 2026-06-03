import streamlit as st
import uuid
from datetime import datetime, timezone

datetime.now(timezone.utc).isoformat()


st.header("📂 Case Management")

if "cases" not in st.session_state:
    st.session_state.cases = []

with st.form("case_form"):
    investigator = st.text_input("Investigator Name")
    description = st.text_area("Case Description")
    submit = st.form_submit_button("Create Case")

    if submit:
        case = {
            "case_id": str(uuid.uuid4()),
            "investigator": investigator,
            "description": description,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "Open"
        }
        st.session_state.cases.append(case)
        st.success(f"Case Created: {case['case_id']}")

st.divider()
st.subheader("Existing Cases")
st.table(st.session_state.cases)
