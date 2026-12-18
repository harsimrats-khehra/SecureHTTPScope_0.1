import csv
import json
from pathlib import Path

from reporting.report_generator import build_assessment_report


FINDING_COLUMNS = [
    "rule_id", "severity", "connection_id", "title",
    "description", "evidence", "recommendation",
]
ANOMALY_COLUMNS = [
    "flow", "anomaly_score", "explanation",
    "features", "deviation_features",
]


def _cell(value):
    """
    Serialize one CSV cell.

    Capture-derived text is untrusted, so strings that a spreadsheet
    would treat as a formula are prefixed with an apostrophe.
    """
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, default=str)

    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value

    return value


def _write(path, columns, rows):
    # utf-8-sig lets Excel on Windows detect the encoding.
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(columns)

        for row in rows:
            writer.writerow([_cell(row.get(column)) for column in columns])


def generate_csv_reports(analysis_result, output_directory):
    """Write findings.csv and anomalies.csv and return their paths."""
    report = build_assessment_report(analysis_result)

    directory = Path(output_directory)
    directory.mkdir(parents=True, exist_ok=True)

    paths = {
        "findings": directory / "findings.csv",
        "anomalies": directory / "anomalies.csv",
    }

    _write(
        paths["findings"],
        FINDING_COLUMNS,
        report["security_assessment"]["findings"],
    )
    _write(
        paths["anomalies"],
        ANOMALY_COLUMNS,
        report["ml_analysis"]["anomalies"],
    )

    return paths
