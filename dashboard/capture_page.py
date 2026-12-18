import tempfile
import uuid
from pathlib import Path

import streamlit as st

from analyzer.pipeline import run_analysis
from config import MAX_UPLOAD_MB
from reporting.report_generator import build_assessment_report
from storage.history import save_assessment

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "demo_tls_localhost.pcapng"


def _analyze(path, save_history, display_name=None):
    with st.spinner("Analyzing capture (TShark, TLS, PKI, ML)..."):
        result = run_analysis(str(path))

    if not result.get("success"):
        st.error(
            f"Analysis stopped at {result.get('stage', 'an unknown stage')}: "
            f"{result.get('message')}"
        )
        return

    if display_name:
        # Report the user's own file name (basename only), not the temp name.
        result["capture"]["file_name"] = Path(display_name).name

    report = build_assessment_report(result)
    st.session_state.update(result=result, report=report, downloads=None)

    if save_history:
        try:
            save_assessment(report)
        except Exception:
            st.warning("The assessment could not be saved to history.")

    st.success("Analysis complete. Use the sidebar to explore the results.")


def render():
    st.header("Capture analysis")
    st.write(
        "Upload a PCAP or PCAPNG file. Only connection metadata is analyzed; "
        "HTTPS payloads are never decrypted. The upload is deleted as soon as "
        "analysis finishes."
    )
    uploaded = st.file_uploader(
        f"Capture file (max {MAX_UPLOAD_MB} MB)", type=["pcap", "pcapng"]
    )
    save_history = st.checkbox("Save a summary to assessment history", value=True)
    left, right = st.columns(2)

    if left.button("Run analysis", type="primary", disabled=uploaded is None):
        # The client-supplied name is never used as a filesystem path.
        suffix = ".pcapng" if uploaded.name.lower().endswith(".pcapng") else ".pcap"

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / f"upload-{uuid.uuid4().hex}{suffix}"
            path.write_bytes(uploaded.getvalue())
            _analyze(path, save_history, uploaded.name)

    if right.button("Analyze bundled demo capture", disabled=not SAMPLE.exists()):
        _analyze(SAMPLE, save_history)
