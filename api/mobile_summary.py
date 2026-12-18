"""Turn an assessment report into the cards the Android app displays."""
from collections import Counter

from reporting.summary import SEVERITY_ORDER, selected_versions, website_profiles

SCORE_LABELS = [(90, "Excellent"), (70, "Good"), (50, "Fair"), (0, "Needs attention")]


def _label(score):
    return next(name for floor, name in SCORE_LABELS if score >= floor)


def _executive_summary(score, alerts, anomalies, tls_seen, cert_issues=0):
    if not tls_seen:
        return ("Not enough TLS handshakes were observed to rate this session. "
                "Keep monitoring and analyze again.")
    parts = ["No rule-based weaknesses were found in the observed TLS "
             "handshakes." if alerts == 0 else
             f"{alerts} TLS configuration issue(s) were found that deserve review."]
    if cert_issues:
        parts.append(f"{cert_issues} certificate(s) could not be validated as trusted; "
                     "see the Certificate tab. This is shown separately from the score.")
    if anomalies:
        parts.append(f"{anomalies} flow(s) looked unusual compared with the rest "
                     "of this session. That is a reason to look closer, not "
                     "evidence of an attack.")
    return " ".join(parts)


def build_mobile_summary(report, result):
    assessment = report["security_assessment"]
    findings = assessment["findings"]
    ml = report["ml_analysis"]
    connections = {c["connection_id"]: c for c in result["connections"]}
    profiles = website_profiles(report)
    flow_times = result.get("flow_times", {})

    # Connections where a ServerHello gave us a version to judge.
    judged = [c for c in connections.values() if c.get("server_hello_count")]
    bad_ids = {f["connection_id"] for f in findings
               if f["severity"] in ("High", "Medium")}
    clean = [c for c in judged if c["connection_id"] not in bad_ids]
    unusual_ids = {a["flow"] for a in ml.get("anomalies", [])}

    versions = Counter(v for c in judged for v in selected_versions(c))
    score = None if not judged else max(0, 100 - assessment["risk_score"])
    alerts = len(bad_ids)

    def status(connection_id):
        if connection_id in bad_ids:
            return "review"
        if connection_id in unusual_ids:
            return "unusual"
        return "ok" if connections[connection_id].get("server_hello_count") else "unknown"

    host_of = {}
    for profile in profiles:
        for connection_id in profile["connection_ids"]:
            host_of[connection_id] = profile["hostname"]

    recent = sorted(connections, key=lambda i: flow_times.get(i, 0), reverse=True)[:20]
    certs = {}
    for item in report["certificate_analysis"].get("analyzed_certificates", []):
        details, pki = item.get("analysis") or {}, item.get("pki_verification") or {}
        certs[item.get("tls_connection_id")] = {
            "issuer": details.get("issuer"),
            "subject": details.get("subject"),
            "valid_until": (details.get("validity") or {}).get("not_after"),
            "key": f"{(details.get('public_key') or {}).get('algorithm')} "
                   f"{(details.get('public_key') or {}).get('key_size')}",
            "chain_status": pki.get("status", "not_checked"),
            "chain_message": pki.get("message"),
        }

    certificate_issues = sum(
        1 for c in certs.values()
        if c["chain_status"] in ("untrusted", "invalid_hostname", "verification_error",
                                 "invalid_configuration"))

    websites = []
    for profile in profiles:
        ids = profile["connection_ids"]
        cert = next((certs[i] for i in ids if i in certs), None)
        websites.append({
            "hostname": profile["hostname"],
            "confidence": profile["confidence"],
            "destination_ips": profile["destination_ips"],
            "tls_versions": profile["tls_versions"],
            "ciphers": sorted({x for i in ids
                               for x in connections[i].get("server_selected_ciphers", [])}),
            "status": max((status(i) for i in ids),
                          key=["unknown", "ok", "unusual", "review"].index),
            "connections": len(ids),
            "packets": sum(connections[i]["total_packets"] for i in ids),
            "bytes": sum(connections[i]["total_bytes"] for i in ids),
            "duration_seconds": max(connections[i]["duration_seconds"] for i in ids),
            "certificate": cert,
            "certificate_note": None if cert else
                "No certificate was visible. TLS 1.3 encrypts it, so this is not a problem.",
            "findings": [{"rule_id": f["rule_id"], "severity": f["severity"],
                          "title": f["title"], "description": f["description"]}
                         for f in profile["findings"]],
        })

    counts = assessment["finding_counts"]
    return {
        "report_generated_at": report["report_metadata"]["generated_at"],
        "security_score": score,
        "score_label": "Not enough data" if score is None else _label(score),
        "score_note": "Project-defined heuristic based on TLS rule findings, "
                      "not an industry rating.",
        "connections": len(connections),
        "tls_version": versions.most_common(1)[0][0] if versions else "N/A",
        "tls_versions": dict(versions),
        "secure_percent": round(100 * len(clean) / len(judged), 1) if judged else None,
        "alerts": alerts,
        "unusual_flows": len(unusual_ids),
        "certificate_issues": certificate_issues,
        "recent_connections": [{
            "host": host_of.get(i) or "Unidentified",
            "address": connections[i]["destination_ip"],
            "protocol": (selected_versions(connections[i]) or
                         [connections[i]["transport_protocol"]])[0],
            "status": status(i),
        } for i in recent],
        "websites": websites,
        "totals": {
            "packets": report["summary"]["packet_count"],
            "bytes": sum(c["total_bytes"] for c in connections.values()),
            "duration_seconds": round(result["session"]["ended"]
                                      - result["session"]["started"], 1),
        },
        "finding_counts": {"info": counts["Informational"],
                           "medium": counts["Medium"], "high": counts["High"]},
        "findings": sorted(
            [{"rule_id": f["rule_id"], "severity": f["severity"], "title": f["title"],
              "description": f["description"], "recommendation": f["recommendation"]}
             for f in findings],
            key=lambda f: SEVERITY_ORDER.index(f["severity"])),
        "executive_summary": _executive_summary(score, alerts, len(unusual_ids),
                                                bool(judged), certificate_issues),
        "recommendations": list(dict.fromkeys(
            f["recommendation"] for f in findings if f.get("recommendation")))
            or ["Keep monitoring enabled and keep your apps and OS updated."],
        "limitations": report["limitations"],
    }
