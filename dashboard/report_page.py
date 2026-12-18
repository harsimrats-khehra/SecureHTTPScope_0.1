import json
import tempfile
from pathlib import Path

import streamlit as st

from reporting.csv_generator import generate_csv_reports
from reporting.pdf_generator import generate_pdf_report
from reporting.report_generator import generate_json_report


def _build(result):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        generate_json_report(result, folder / "report.json")
        generate_pdf_report(result, folder / "report.pdf")
        generate_csv_reports(result, folder)
        return {
            name: (folder / name).read_bytes()
            for name in ("report.json", "report.pdf", "findings.csv", "anomalies.csv")
        }


def render(result):
    st.header("Reports")

    if not st.session_state.get("downloads"):
        try:
            st.session_state["downloads"] = _build(result)
        except Exception as error:
            st.error(f"Report generation failed: {error}")
            return

    files = st.session_state["downloads"]
    cols = st.columns(4)
    cols[0].download_button("JSON report", files["report.json"],
                            "securehttpscope-report.json", "application/json")
    cols[1].download_button("PDF report", files["report.pdf"],
                            "securehttpscope-report.pdf", "application/pdf")
    cols[2].download_button("Findings CSV", files["findings.csv"],
                            "findings.csv", "text/csv")
    cols[3].download_button("Anomalies CSV", files["anomalies.csv"],
                            "anomalies.csv", "text/csv")
    st.caption("All formats are generated from the same analysis result.")
    st.subheader("Limitations")
    for item in json.loads(files["report.json"])["limitations"]:
        st.write(f"- {item}")
