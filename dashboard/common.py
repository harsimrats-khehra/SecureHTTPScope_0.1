import pandas as pd
import streamlit as st


def table(rows, empty="Nothing observed."):
    """Show a list of dicts as a table, or a short note when empty."""
    if not rows:
        st.info(empty)
        return

    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def posture_badge(posture, score):
    text = f"{posture} (rule-based score {score}/100)"
    if score >= 70:
        st.error(text)
    elif score >= 35:
        st.warning(text)
    elif score > 0:
        st.info(text)
    else:
        st.success(text)
