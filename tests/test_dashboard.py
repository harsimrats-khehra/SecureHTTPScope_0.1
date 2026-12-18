import shutil
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from analyzer.pipeline import run_analysis
from reporting.report_generator import build_assessment_report

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "samples" / "demo_tls_localhost.pcapng"
PAGES = [
    "Overview", "TLS security", "Certificates", "Website profiles",
    "Traffic analytics", "AI anomaly detection", "Reports",
]

needs_tshark = pytest.mark.skipif(
    shutil.which("tshark") is None, reason="TShark is not installed"
)


@pytest.fixture(scope="module")
def analysis():
    result = run_analysis(str(SAMPLE))
    return result, build_assessment_report(result)


def open_app(result=None, report=None):
    app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    if report is not None:
        app.session_state["result"] = result
        app.session_state["report"] = report
    return app.run()


def test_pages_ask_for_analysis_first():
    app = open_app()
    app.sidebar.radio[0].set_value("Overview").run()
    assert "Run an analysis" in app.info[0].value


@needs_tshark
@pytest.mark.parametrize("page", PAGES)
def test_every_page_renders_without_error(analysis, page):
    app = open_app(*analysis)
    app.sidebar.radio[0].set_value(page).run()

    assert not app.exception
    # A red risk banner is legitimate; a failed section is not.
    assert not [e for e in app.error if "could not be displayed" in e.value]
    assert not [e for e in app.error if "failed" in e.value.lower()]


@needs_tshark
def test_demo_capture_button_runs_full_analysis(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUREHTTPSCOPE_HISTORY_DB", str(tmp_path / "h.db"))
    app = open_app()
    app.button[1].click().run()

    assert not app.exception
    assert app.session_state["report"]["summary"]["packet_count"] > 0


@needs_tshark
def test_demo_pipeline_findings_and_report(analysis):
    _, report = analysis
    rule_ids = {f["rule_id"] for f in report["security_assessment"]["findings"]}
    assert {"TLS-001", "TLS-006", "TLS-007"} <= rule_ids
    assert report["ml_analysis"]["status"] == "complete"
