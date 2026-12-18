import pandas as pd
import streamlit as st

from dashboard.common import table


def render(report):
    st.header("Traffic analytics")
    traffic = report["traffic_analysis"]
    windows = traffic["windows"]
    st.caption(f"Time windows of {traffic.get('window_seconds')} seconds.")

    if not windows:
        st.info("No time windows could be built from this capture.")
        return

    frame = pd.DataFrame([
        {"window": w["window_index"], **w["features"]} for w in windows
    ]).set_index("window")

    left, right = st.columns(2)
    left.subheader("Bytes per window")
    left.bar_chart(frame["total_bytes"])
    right.subheader("Packets per window")
    right.bar_chart(frame["total_packets"])
    st.subheader("Window features")
    st.dataframe(frame, width="stretch")

    st.subheader("Data quality")
    table([
        {"window": w["window_index"], **w.get("quality", {})} for w in windows
    ])
    st.caption("Data-quality counters are kept apart from traffic features.")
