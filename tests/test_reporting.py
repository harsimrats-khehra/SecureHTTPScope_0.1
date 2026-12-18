import csv
import json

import pytest

from reporting.csv_generator import generate_csv_reports
from reporting.pdf_generator import generate_pdf_report
from reporting.report_generator import (
    build_assessment_report,
    generate_json_report,
)


def finding(severity, title="Example"):
    return {
        "rule_id": "TLS-001", "severity": severity, "title": title,
        "description": "d", "evidence": {}, "recommendation": "r",
        "connection_id": "c1",
    }


def result(**changes):
    base = {
        "success": True,
        "capture": {"file_name": "a.pcap", "file_path": "/secret/dir/a.pcap"},
        "findings": [],
        "ml_status": "complete",
        "ml": {
            "status": "complete", "anomaly_count": 1,
            "anomalies": [{"flow": "f1", "anomaly_score": 0.1}],
        },
    }
    return {**base, **changes}


def test_score_ignores_informational_and_ml():
    report = build_assessment_report(result(findings=[
        finding("High"), finding("Medium"), finding("Informational"),
    ]))
    assert report["security_assessment"]["risk_score"] == 35


def test_score_is_capped():
    report = build_assessment_report(result(findings=[finding("High")] * 9))
    assert report["security_assessment"]["risk_score"] == 100


def test_ml_anomalies_are_reported():
    report = build_assessment_report(result())
    assert report["ml_analysis"]["anomalies"][0]["flow"] == "f1"


def test_local_paths_are_removed(tmp_path):
    path = generate_json_report(
        result(certificates={"message": "cannot open /secret/dir/a.pcap"}),
        tmp_path / "r.json",
    )
    text = path.read_text(encoding="utf-8")
    assert "/secret/dir" not in text
    assert json.loads(text)["capture"]["file_name"] == "a.pcap"


def test_failed_analysis_is_rejected():
    with pytest.raises(ValueError):
        build_assessment_report({"success": False})


def test_csv_blocks_spreadsheet_formulas(tmp_path):
    paths = generate_csv_reports(
        result(findings=[finding("High", "=HYPERLINK(1)")]), tmp_path
    )
    with paths["findings"].open(encoding="utf-8-sig", newline="") as file:
        assert next(csv.DictReader(file))["title"] == "'=HYPERLINK(1)"


@pytest.mark.parametrize("changes", [
    {},
    {"ml": {}, "ml_status": "unavailable"},
    {"certificates": {"success": False}},
    {"findings": [finding("High", "<b>unclosed & ünïcode")]},
])
def test_pdf_is_generated(tmp_path, changes):
    path = generate_pdf_report(result(**changes), tmp_path / "out" / "r.pdf")
    assert path.read_bytes().startswith(b"%PDF")
