import pytest

from reporting.report_generator import build_assessment_report
from storage import history


def make_report(finding_severity="High"):
    return build_assessment_report({
        "success": True,
        "capture": {"file_name": "a.pcap", "file_format": "PCAP"},
        "packet_count": 10,
        "connection_count": 1,
        "connections": [{
            "connection_id": "c1", "server_hello_count": 1,
            "server_legacy_versions": ["0x0303"],
        }],
        "website_identification": {"connections": [{
            "connection_id": "c1", "hostname": "example.com",
            "confidence": "identified", "destination_ip": "1.2.3.4",
        }]},
        "findings": [{
            "rule_id": "TLS-006", "severity": finding_severity, "title": "t",
            "description": "d", "evidence": {"x": 1}, "recommendation": "r",
            "connection_id": "c1",
        }],
        "ml_status": "insufficient_data",
        "ml": {"status": "insufficient_data", "anomaly_count": 0, "anomalies": []},
    })


@pytest.fixture
def db(tmp_path):
    return tmp_path / "h.sqlite3"


def test_assessment_round_trip(db):
    first = history.save_assessment(make_report(), db)
    history.save_assessment(make_report("Medium"), db)

    assert len(history.list_assessments(db)) == 2
    assert history.get_findings(first, db)[0]["rule_id"] == "TLS-006"


def test_website_seen_across_assessments(db):
    history.save_assessment(make_report(), db)
    history.save_assessment(make_report(), db)

    site = history.list_websites(db)[0]
    assert site["hostname"] == "example.com"
    assert site["assessments"] == 2
    assert len(history.website_history("example.com", db)) == 2


def test_delete_cascades(db):
    identifier = history.save_assessment(make_report(), db)
    history.delete_assessment(identifier, db)

    assert history.list_assessments(db) == []
    assert history.list_websites(db) == []
    assert history.get_findings(identifier, db) == []
