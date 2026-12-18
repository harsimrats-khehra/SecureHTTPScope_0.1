import pandas as pd
import streamlit as st

from dashboard.common import table


def render(report):
    st.header("AI anomaly detection")
    ml = report["ml_analysis"]
    st.write(f"Status: **{ml['status']}**")

    if ml["status"] != "complete":
        st.info(ml.get("message") or "ML analysis did not run for this capture.")
        for error in ml.get("errors", []):
            st.warning(error)
        return

    if ml["mode"] == "exploratory_within_capture":
        st.warning(
            "Exploratory mode: flows are compared only with other flows in "
            "this capture, not with known-good traffic."
        )
    else:
        st.info("Compared with a locally trained baseline. " + ml.get("note", ""))

    cols = st.columns(2)
    cols[0].metric("Flows analyzed", ml["flow_count"])
    cols[1].metric("Anomalous flows", ml["anomaly_count"])
    st.caption(ml["score_interpretation"])

    anomalies = ml["anomalies"]

    if not anomalies:
        st.success("No flows were flagged.")
        return

    table([{"flow": a["flow"], "score": a["anomaly_score"],
            "deviating_features": len(a["deviation_features"]),
            "explanation": a["explanation"]} for a in anomalies])

    choice = st.selectbox("Inspect a flow", [a["flow"] for a in anomalies])
    anomaly = next(a for a in anomalies if a["flow"] == choice)
    st.dataframe(
        pd.DataFrame([anomaly["features"]]).T.rename(columns={0: "value"}),
        width="stretch",
    )
    table(anomaly["deviation_features"], "No single feature left its reference range.")

    st.info(
        "Investigation guidance: an anomaly means unusual relative to the "
        "reference data. Check the website profile, retransmissions or resets, "
        "and TLS alerts for that flow, and confirm with a second capture. "
        "It does not show an attack."
    )
