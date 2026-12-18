"""SecureHTTPScope dashboard. Run with: python -m streamlit run app.py"""
import streamlit as st

from config import PRODUCT_NAME, PRODUCT_VERSION
from dashboard import (
    anomaly_page, capture_page, certificate_page, history_page, overview,
    report_page, tls_page, traffic_page, website_page,
)

st.set_page_config(page_title=PRODUCT_NAME, page_icon="🛡️", layout="wide")

PAGES = {
    "Capture analysis": None,
    "Overview": overview.render,
    "TLS security": tls_page.render,
    "Certificates": certificate_page.render,
    "Website profiles": website_page.render,
    "Traffic analytics": traffic_page.render,
    "AI anomaly detection": anomaly_page.render,
    "Reports": None,
    "History": None,
}

st.sidebar.title(f"🛡️ {PRODUCT_NAME}")
st.sidebar.caption(f"v{PRODUCT_VERSION} | HTTPS security posture from metadata")
page = st.sidebar.radio("Page", list(PAGES))
st.sidebar.caption(
    "Passive analysis only. No decryption. Missing data is not treated as a "
    "vulnerability."
)

report = st.session_state.get("report")
result = st.session_state.get("result")

if page == "Capture analysis":
    capture_page.render()
elif page == "History":
    history_page.render()
elif report is None:
    st.info("Run an analysis on the Capture analysis page first.")
elif page == "Reports":
    report_page.render(result)
else:
    try:
        PAGES[page](report)
    except Exception as error:  # one broken section must not hide the others
        st.error(f"This section could not be displayed: {error}")
