
import json

from config import PRODUCT_VERSION
from datetime import datetime, timezone
from pathlib import Path


def _json_serializer(value):
    """Handle values that standard JSON cannot serialize."""
    if isinstance(value, (datetime,)):
        return value.isoformat()

    if isinstance(value, Path):
        return str(value)

    if isinstance(value, set):
        return list(value)

    if hasattr(value, "item"):
        return value.item()

    return str(value)


def _redact_paths(value, capture_path=None):
    """Remove local filesystem paths before a report leaves the machine."""
    if isinstance(value, dict):
        return {
            key: (
                Path(str(item)).name if key == "path" and item
                else _redact_paths(item, capture_path)
            )
            for key, item in value.items()
            if key != "file_path"
        }

    if isinstance(value, (list, tuple)):
        return [_redact_paths(item, capture_path) for item in value]

    if isinstance(value, str) and capture_path:
        return value.replace(str(capture_path), Path(capture_path).name)

    return value


def build_assessment_report(analysis_result):
    """
    Build a structured security assessment report
    from SecureHTTPScope's pipeline output.
    """

    if not isinstance(analysis_result, dict):
        raise TypeError("Analysis result must be a dictionary.")

    if not analysis_result.get("success"):
        raise ValueError("Cannot generate a report from failed analysis.")

    findings = analysis_result.get("findings", [])

    severity_counts = {
        "High": 0,
        "Medium": 0,
        "Informational": 0,
    }

    for finding in findings:
        severity = finding.get("severity")

        if severity in severity_counts:
            severity_counts[severity] += 1

    # Project-defined score. Informational observations do not
    # contribute to the security risk score.
    risk_score = min(
        100,
        severity_counts["High"] * 25
        + severity_counts["Medium"] * 10,
    )

    if risk_score >= 70:
        posture = "High Risk"
    elif risk_score >= 35:
        posture = "Elevated Risk"
    elif risk_score > 0:
        posture = "Needs Review"
    else:
        posture = "No configured rule findings"

    aggregation = dict(analysis_result.get("aggregation") or {})
    windows = analysis_result.get("windows") or []
    # Windows are listed once, under traffic_analysis["windows"].
    aggregation.pop("windows", None)

    ml = analysis_result.get("ml") or {}

    report = {
        "report_metadata": {
            "product": "SecureHTTPScope",
            "report_type": "HTTPS Security Posture Assessment",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "report_version": "1.1",
            "product_version": PRODUCT_VERSION,
        },

        "capture": analysis_result.get("capture", {}),

        "summary": {
            "packet_count": analysis_result.get("packet_count", 0),
            "connection_count": analysis_result.get("connection_count", 0),
            "tls_connection_count": (
                analysis_result.get("tls_analysis", {}).get(
                    "total_connections", 0
                )
            ),
            "certificate_count": (
                analysis_result.get("certificates", {}).get(
                    "total_certificates", 0
                )
            ),
            "ml_status": analysis_result.get("ml_status", "not_run"),
        },

        "security_assessment": {
            "risk_score": risk_score,
            "posture": posture,
            "scoring_method": (
                "Project-defined heuristic: High=25, Medium=10, "
                "Informational=0, capped at 100. "
                "This is not an industry-standard rating."
            ),
            "finding_counts": severity_counts,
            "findings": findings,
        },

        "tls_analysis": analysis_result.get("tls_analysis", {}),

        "certificate_analysis": analysis_result.get(
            "certificates", {}
        ),

        "dns": analysis_result.get("dns", {}),

        "website_identification": analysis_result.get(
            "website_identification", {}
        ),

        "traffic_analysis": {
            "window_seconds": analysis_result.get("window_seconds"),
            "aggregation": aggregation,
            "windows": windows,
        },

        "connections": analysis_result.get("connections", []),

        "ml_analysis": {
            **ml,
            "status": analysis_result.get("ml_status", "not_run"),
            "errors": analysis_result.get("ml_errors", []),
            "anomaly_count": ml.get("anomaly_count", 0),
            "anomalies": ml.get("anomalies", []),
            "interpretation": (
                "ML anomalies are indicators for investigation, "
                "not proof of malicious activity or confirmed "
                "vulnerabilities."
            ),
        },

        "limitations": [
            "Analysis is based on observable network metadata.",
            "HTTPS application payloads are not decrypted.",
            "Missing TLS or certificate metadata does not automatically "
            "indicate insecure traffic.",
            "Certificate revocation status is not confirmed unless "
            "CRL or OCSP evidence has been verified.",
            "ML anomaly signals are not attack probabilities.",
            "The risk score is a project-defined assessment heuristic.",
        ],
    }

    capture_path = (analysis_result.get("capture") or {}).get("file_path")

    return _redact_paths(report, capture_path)


def generate_json_report(analysis_result, output_path):
    """Generate and save a JSON assessment report."""

    report = build_assessment_report(analysis_result)

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False,
            default=_json_serializer,
        )

    return output_path
