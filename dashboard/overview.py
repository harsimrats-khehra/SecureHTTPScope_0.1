import streamlit as st

from dashboard.common import posture_badge


def render(report):
    st.header("Overview")
    summary = report["summary"]
    assessment = report["security_assessment"]
    ml = report["ml_analysis"]

    posture_badge(assessment["posture"], assessment["risk_score"])

    cols = st.columns(4)
    cols[0].metric("Packets", summary["packet_count"])
    cols[1].metric("Connections", summary["connection_count"])
    cols[2].metric("TLS connections", summary["tls_connection_count"])
    cols[3].metric("Certificate observations", summary["certificate_count"])

    cols = st.columns(4)
    websites = report["website_identification"].get("connections", [])
    cols[0].metric(
        "Websites", len({w["hostname"] for w in websites if w.get("hostname")})
    )
    cols[1].metric("Rule findings", len(assessment["findings"]))
    cols[2].metric("ML anomalies", ml["anomaly_count"])
    cols[3].metric("ML status", ml["status"])

    counts = assessment["finding_counts"]
    st.write(
        f"Findings by severity: **{counts['High']} High**, "
        f"**{counts['Medium']} Medium**, "
        f"**{counts['Informational']} Informational**."
    )
    st.caption(assessment["scoring_method"])
    st.caption(
        "ML anomalies are shown separately and never change the rule-based score."
    )
