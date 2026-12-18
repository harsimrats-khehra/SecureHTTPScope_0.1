import pandas as pd
import streamlit as st

from dashboard.common import table
from reporting.summary import SEVERITY_ORDER, tls_rows


def render(report):
    st.header("TLS security")
    rows = tls_rows(report)

    if not rows:
        st.info("No TLS handshakes were observed in this capture.")
        return

    versions = pd.Series([r["selected_version"] for r in rows]).value_counts()
    st.subheader("Selected TLS versions")
    st.bar_chart(versions)

    st.subheader("Handshake observations")
    table(rows)

    missing = [r for r in rows if r["selected_version"] == "Not observed"]
    st.subheader("Missing metadata")
    st.write(
        f"{len(missing)} of {len(rows)} TLS connections had no observable "
        "ServerHello version. This is **not** a vulnerability: TLS 1.3 "
        "encrypts later handshake fields, QUIC differs from TLS over TCP, and "
        "captures can be incomplete."
    )

    st.subheader("Rule findings")
    findings = sorted(
        report["security_assessment"]["findings"],
        key=lambda f: SEVERITY_ORDER.index(f.get("severity", "Informational")),
    )

    for finding in findings:
        with st.expander(
            f"{finding['severity']} | {finding['rule_id']} | {finding['title']}"
        ):
            st.write(finding["description"])
            st.json(finding["evidence"])
            st.write(f"**Recommendation:** {finding['recommendation']}")
            st.caption(f"Connection: {finding['connection_id']}")

    if not findings:
        st.success("No configured rule findings.")
