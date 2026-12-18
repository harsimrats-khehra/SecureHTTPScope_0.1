from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

from reporting.report_generator import build_assessment_report


# Keeps the PDF readable; JSON and CSV always hold the full data.
MAX_ROWS = 100
PAGE_WIDTH = A4[0] - 72

STYLES = getSampleStyleSheet()
CELL = STYLES["BodyText"].clone("cell", fontSize=7.5, leading=9)

VERSION_NAMES = {
    "0x0300": "SSL 3.0", "0x0301": "TLS 1.0", "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2", "0x0304": "TLS 1.3",
}


def _text(value):
    """Escape untrusted text so it cannot act as ReportLab markup."""
    if value is None or value == "" or value == []:
        return "Not observed"

    if isinstance(value, (list, tuple)):
        value = ", ".join(str(item) for item in value)

    return escape(str(value))


def _paragraph(value, style=STYLES["BodyText"]):
    return Paragraph(_text(value), style)


def _heading(title):
    return Paragraph(escape(title), STYLES["Heading2"])


def _table(header, rows, widths):
    if not rows:
        return [_paragraph("Nothing observed.")]

    data = [
        [_paragraph(item, CELL) for item in row]
        for row in [header] + rows[:MAX_ROWS]
    ]
    table = Table(
        data,
        colWidths=[PAGE_WIDTH * width for width in widths],
        repeatRows=1,
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dbe5f1")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    parts = [table]

    if len(rows) > MAX_ROWS:
        parts.append(_paragraph(
            f"{len(rows) - MAX_ROWS} more rows are in the JSON/CSV export."
        ))

    return parts


def _selected_version(connection):
    if not connection.get("server_hello_count"):
        return None

    versions = (
        connection.get("server_selected_versions")
        or connection.get("server_legacy_versions")
        or []
    )
    return [VERSION_NAMES.get(item.lower(), item) for item in versions]


def generate_pdf_report(analysis_result, output_path):
    """Generate a human-readable PDF assessment report."""
    report = build_assessment_report(analysis_result)

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    meta = report["report_metadata"]
    summary = report["summary"]
    assessment = report["security_assessment"]
    capture = report["capture"]
    findings = assessment["findings"]
    certificates = report["certificate_analysis"]
    websites = report["website_identification"]
    traffic = report["traffic_analysis"]
    ml = report["ml_analysis"]
    connections = [
        item for item in report["connections"]
        if item.get("client_hello_count") or item.get("server_hello_count")
    ]

    story = [
        Paragraph("SecureHTTPScope Assessment Report", STYLES["Title"]),
        _paragraph(
            f"Generated {meta['generated_at']} | "
            f"Report version {meta['report_version']}"
        ),

        _heading("Executive summary"),
        _paragraph(
            f"Posture: {assessment['posture']}. "
            f"Rule-based risk score: {assessment['risk_score']}/100. "
            f"ML anomalies (scored separately): "
            f"{ml['anomaly_count']}."
        ),

        _heading("Capture information"),
        *_table(["Item", "Value"], [
            ["File", capture.get("file_name")],
            ["Format", capture.get("file_format")],
            ["Size (bytes)", capture.get("file_size")],
            ["Packets", summary["packet_count"]],
            ["Connections", summary["connection_count"]],
            ["TLS connections", summary["tls_connection_count"]],
            ["Certificate observations", summary["certificate_count"]],
        ], [0.35, 0.65]),

        _heading("Security posture and severity breakdown"),
        *_table(["Severity", "Count"], [
            [name, count]
            for name, count in assessment["finding_counts"].items()
        ], [0.35, 0.65]),
        _paragraph(assessment["scoring_method"]),

        _heading("TLS analysis"),
        *_table(
            ["Connection", "Server name", "Selected version", "Selected cipher"],
            [[
                item.get("connection_id"),
                item.get("server_names"),
                _selected_version(item),
                item.get("server_selected_ciphers"),
            ] for item in connections],
            [0.22, 0.34, 0.22, 0.22],
        ),

        _heading("Certificate and PKI analysis"),
    ]

    if certificates.get("success") is False:
        story.append(_paragraph("Certificate analysis was unavailable."))
    else:
        rows = []

        for item in certificates.get("analyzed_certificates", []):
            details = item.get("analysis") or {}
            pki = item.get("pki_verification") or {}
            revocation = pki.get("revocation") or {}
            rows.append([
                details.get("subject"),
                details.get("issuer"),
                (details.get("validity") or {}).get("not_after"),
                f"{pki.get('status', 'not_checked')}: {pki.get('message', '')}",
                revocation.get("status", "not_checked"),
            ])

        story += _table(
            ["Subject", "Issuer", "Expires", "Chain validation", "Revocation"],
            rows,
            [0.17, 0.17, 0.17, 0.35, 0.14],
        )

    story += [
        _heading("Website identification"),
        *_table(
            ["Hostname", "Confidence", "Evidence", "Destination"],
            [[
                item.get("hostname") or "Unidentified",
                item.get("confidence"),
                item.get("evidence"),
                item.get("destination_ip"),
            ] for item in websites.get("connections", [])],
            [0.34, 0.16, 0.28, 0.22],
        ),

        _heading("Security findings"),
        *_table(
            ["Rule", "Severity", "Connection", "Finding", "Evidence"],
            [[
                item.get("rule_id"),
                item.get("severity"),
                item.get("connection_id"),
                f"{item.get('title')}. {item.get('description')}",
                "; ".join(
                    f"{key}={value}"
                    for key, value in (item.get("evidence") or {}).items()
                ),
            ] for item in sorted(
                findings,
                key=lambda f: ["High", "Medium", "Informational"].index(
                    f.get("severity", "Informational")
                ),
            )],
            [0.1, 0.13, 0.15, 0.34, 0.28],
        ),

        _heading("Traffic analysis"),
        *_table(
            ["Window", "Packets", "Bytes", "TLS handshakes", "Destinations"],
            [[
                window.get("window_index"),
                (window.get("features") or {}).get("total_packets"),
                (window.get("features") or {}).get("total_bytes"),
                (window.get("features") or {}).get("tls_handshakes"),
                (window.get("features") or {}).get("unique_destinations"),
            ] for window in traffic["windows"]],
            [0.2] * 5,
        ),

        _heading("ML anomaly analysis"),
        _paragraph(
            f"Status: {ml['status']}. Mode: {ml.get('mode', 'not run')}. "
            f"{ml.get('note') or ml.get('message', '')}"
        ),
        _paragraph(ml["interpretation"]),
        *_table(
            ["Flow", "Score (not a probability)", "Explanation"],
            [[
                item.get("flow"),
                item.get("anomaly_score"),
                item.get("explanation"),
            ] for item in ml["anomalies"]],
            [0.2, 0.15, 0.65],
        ),

        _heading("Recommendations"),
    ]

    recommendations = list(dict.fromkeys(
        item["recommendation"]
        for item in findings
        if item.get("recommendation")
    ))
    story += [_paragraph(item) for item in recommendations] or [
        _paragraph("No rule-based recommendations for this capture.")
    ]

    story += [_heading("Limitations and methodology"), Spacer(1, 4)]
    story += [_paragraph(item) for item in report["limitations"]]

    SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=36,
        rightMargin=36,
        title="SecureHTTPScope Assessment Report",
    ).build(story)

    return output_path
