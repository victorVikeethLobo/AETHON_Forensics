import streamlit as st

st.set_page_config(
    page_title="Aethon Forensics",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Sidebar
st.sidebar.image("assets/aethon_logo.png", use_container_width=True)


# Load CSS
with open("assets/styles.css") as f:
    st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)

# Centered Header
col1, col2, col3 = st.columns([1, 2, 1])
with col2:
    st.image("assets/aethon_logo.png", width=160)
    st.markdown(
        "<h1 style='text-align: center;'>Aethon Forensics</h1>",
        unsafe_allow_html=True
    )
    st.markdown(
        "<p style='text-align:center; color:#9ca3af;'>Investigator Dashboard</p>",
        unsafe_allow_html=True
    )
