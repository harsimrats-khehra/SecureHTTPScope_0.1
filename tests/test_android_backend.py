import base64
import copy
import subprocess

import pytest
from fastapi.testclient import TestClient

from analyzer.metadata_ingest import MetadataError, analyze_metadata, validate_metadata
from api.app import create_app


def flow(flow_id="tcp-1", sni="example.com", selected="0x0304", cipher="0x1301",
         ip="1.2.3.4", **extra):
    tls = {"client_hello": {"sni": sni, "offered_versions": ["0x0304", "0x0303"],
                            "offered_ciphers": ["0x1301", "0xc02f"]},
           "server_hello": {"selected_version": selected, "legacy_version": "0x0303",
                            "cipher": cipher}}
    base = {"flow_id": flow_id, "protocol": "TCP", "dst_ip": ip, "dst_port": 443,
            "first_seen": 100.0, "last_seen": 102.0, "packets_out": 5, "packets_in": 6,
            "bytes_out": 500, "bytes_in": 4000, "tls": tls}
    base.update(extra)
    return base


def payload(*flows, dns=None):
    return {"schema_version": 1, "flows": list(flows), "dns": dns or []}


def test_clean_tls13_flow_has_no_findings():
    result = analyze_metadata(payload(flow()))
    assert result["findings"] == []
    assert result["website_identification"]["connections"][0]["confidence"] == "identified"


def test_weak_server_choices_are_flagged_by_shared_rules():
    result = analyze_metadata(payload(
        flow("a", selected=None, cipher="0x002f"),
        flow("b", selected=None, cipher="0x0005"),
    ))
    rules = {f["rule_id"] for f in result["findings"]}
    assert "TLS-006" in rules and "TLS-002" in rules


def test_missing_server_hello_is_informational_not_a_vulnerability():
    item = flow()
    del item["tls"]["server_hello"]
    findings = analyze_metadata(payload(item))["findings"]
    assert findings and all(f["severity"] == "Informational" for f in findings)


def test_dns_gives_probable_name_and_ambiguity_gives_none():
    plain = flow(sni=None)
    plain["tls"] = None
    one = analyze_metadata(payload(plain, dns=[{"name": "a.test", "answers": ["1.2.3.4"]}]))
    assert one["website_identification"]["connections"][0]["confidence"] == "probable"
    two = analyze_metadata(payload(plain, dns=[
        {"name": "a.test", "answers": ["1.2.3.4"]},
        {"name": "b.test", "answers": ["1.2.3.4"]}]))
    assert two["website_identification"]["connections"][0]["hostname"] is None


@pytest.mark.parametrize("mutate", [
    lambda p: p.update(schema_version=2),
    lambda p: p["flows"][0].update(protocol="ICMP"),
    lambda p: p["flows"][0].update(dst_ip="not-an-ip"),
    lambda p: p["flows"][0].update(dst_port=70000),
    lambda p: p["flows"][0]["tls"]["client_hello"].update(offered_versions=["bad"]),
    lambda p: p["flows"][0]["tls"].update(certificates_der_b64=["!!!"]),
    lambda p: p["flows"].append(copy.deepcopy(p["flows"][0])),
])
def test_malformed_metadata_is_rejected(mutate):
    document = payload(flow())
    mutate(document)
    with pytest.raises(MetadataError):
        validate_metadata(document)


def local_certificate(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(tmp_path / "k"), "-out", str(tmp_path / "c"),
                    "-days", "2", "-subj", "/CN=example.com",
                    "-outform", "DER"], check=True, capture_output=True)
    return base64.b64encode((tmp_path / "c").read_bytes()).decode()


def test_certificate_is_validated_and_self_signed_is_not_trusted(tmp_path):
    item = flow(selected=None)
    item["tls"]["certificates_der_b64"] = [local_certificate(tmp_path)]
    result = analyze_metadata(payload(item))
    cert = result["certificates"]["analyzed_certificates"][0]
    assert cert["pki_verification"]["status"] == "untrusted"
    assert cert["pki_verification"]["revocation"]["status"] == "not_checked"
    body = client().post("/api/v1/assessments", json=payload(item)).json()
    assert body["certificate_issues"] == 1
    assert "could not be validated" in body["executive_summary"]


def client(key=None):
    return TestClient(create_app(api_key=key, save_history=False))


def sample_flows(count=8):
    return payload(*[flow(f"tcp-{i}", ip=f"1.2.3.{i + 1}") for i in range(count)])


def test_api_returns_mobile_summary_and_pdf():
    api = client()
    reply = api.post("/api/v1/assessments", json=sample_flows())
    assert reply.status_code == 200
    body = reply.json()
    assert body["security_score"] == 100 and body["tls_version"] == "TLS 1.3"
    assert body["secure_percent"] == 100.0 and body["connections"] == 8
    pdf = api.get(f"/api/v1/assessments/{body['assessment_id']}/report.pdf")
    assert pdf.content.startswith(b"%PDF")


def test_api_score_drops_for_weak_tls_and_never_counts_ml_as_risk():
    weak = payload(flow("w", selected=None, cipher="0x002f"))
    body = client().post("/api/v1/assessments", json=weak).json()
    # Two Medium rules (TLS-006, TLS-007) fire on one connection: 100 - 20.
    assert body["security_score"] == 80 and body["alerts"] == 1
    assert body["secure_percent"] == 0.0


def test_api_without_tls_gives_no_score_instead_of_a_fake_one():
    item = flow()
    item["tls"] = None
    body = client().post("/api/v1/assessments", json=payload(item)).json()
    assert body["security_score"] is None
    assert body["score_label"] == "Not enough data"


def test_api_key_and_validation_errors():
    api = client("secret")
    assert api.post("/api/v1/assessments", json=payload()).status_code == 401
    headers = {"X-API-Key": "secret"}
    assert api.post("/api/v1/assessments", json=payload(), headers=headers).status_code == 200
    assert api.post("/api/v1/assessments", content=b"{", headers=headers).status_code == 400
    assert api.post("/api/v1/assessments", json={"schema_version": 9},
                    headers=headers).status_code == 422
    assert api.get("/api/v1/assessments/nope/report.pdf", headers=headers).status_code == 404


def test_snapshot_produced_by_the_kotlin_collector_is_accepted():
    """android/core-tests/run.py writes this from a real OpenSSL TLS 1.2 session."""
    from pathlib import Path
    import json

    path = Path(__file__).resolve().parent.parent / "android" / "core-tests" / "fixtures" / "sample_snapshot.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    result = analyze_metadata(document)
    flow = result["connections"][0]

    assert flow["server_names"] == ["localhost"]
    assert flow["server_selected_ciphers"] == ["0xc02f"]
    assert result["certificates"]["total_certificates"] == 1
    # The test server uses a self-signed certificate, so it must not be trusted.
    cert = result["certificates"]["analyzed_certificates"][0]
    assert cert["pki_verification"]["status"] == "untrusted"
    assert result["findings"] == []  # TLS 1.2 + ECDHE-GCM is not a weak choice
