import streamlit as st

from dashboard.common import table
from storage.history import (
    delete_assessment, get_findings, list_assessments,
    list_websites, website_history,
)


def render():
    st.header("Assessment history")
    st.caption("Only summaries are stored, never raw packets.")
    assessments = list_assessments()

    if not assessments:
        st.info("No saved assessments yet.")
        return

    table(assessments)
    choice = st.selectbox(
        "Assessment", [a["assessment_id"] for a in assessments],
        format_func=lambda i: next(
            f"#{i} {a['filename']} ({a['posture']})"
            for a in assessments if a["assessment_id"] == i
        ),
    )
    table([{k: f[k] for k in ("rule_id", "severity", "title", "connection_id")}
           for f in get_findings(choice)], "No findings were stored.")

    if st.button("Delete this assessment"):
        delete_assessment(choice)
        st.rerun()

    st.subheader("Websites over time")
    websites = list_websites()
    table(websites)

    if websites:
        host = st.selectbox("Website", [w["hostname"] for w in websites])
        table(website_history(host))
