import streamlit as st

from dashboard.common import table
from reporting.summary import website_profiles


def render(report):
    st.header("Website profiles")
    profiles = website_profiles(report)

    if not profiles:
        st.info("No connections could be grouped into websites.")
        return

    table([{
        "hostname": p["hostname"],
        "confidence": ", ".join(p["confidence"]),
        "destination_ips": ", ".join(p["destination_ips"]),
        "connections": len(p["connection_ids"]),
        "tls_versions": ", ".join(p["tls_versions"]) or "Not observed",
        "findings": len(p["findings"]),
        "anomalies": len(p["anomalies"]),
    } for p in profiles])

    choice = st.selectbox("Inspect a website", [p["hostname"] for p in profiles])
    profile = next(p for p in profiles if p["hostname"] == choice)

    st.subheader(choice)
    st.write("Connections:", ", ".join(profile["connection_ids"]))
    table(
        [{"rule": f["rule_id"], "severity": f["severity"], "title": f["title"]}
         for f in profile["findings"]],
        "No rule findings for this website.",
    )
    table(
        [{"flow": a["flow"], "score": a["anomaly_score"],
          "explanation": a["explanation"]} for a in profile["anomalies"]],
        "No ML anomalies for this website.",
    )
    st.caption(
        "Hostnames come from TLS SNI (identified) or a unique DNS match "
        "(probable). Unidentified traffic is never assigned an invented name."
    )
