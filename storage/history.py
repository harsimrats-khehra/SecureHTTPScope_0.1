"""SQLite assessment history. Stores summaries only, never raw packets."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from config import HISTORY_DB
from reporting.summary import SEVERITY_ORDER, website_profiles

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments (
    assessment_id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT, file_format TEXT, packet_count INTEGER,
    connection_count INTEGER, risk_score INTEGER, posture TEXT,
    ml_mode TEXT, anomaly_count INTEGER, generated_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments ON DELETE CASCADE,
    connection_id TEXT, rule_id TEXT, severity TEXT, title TEXT,
    description TEXT, evidence_json TEXT, recommendation TEXT
);
CREATE TABLE IF NOT EXISTS website_observations (
    observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments ON DELETE CASCADE,
    hostname TEXT NOT NULL, confidence TEXT, destination_ips TEXT,
    connection_count INTEGER, tls_versions TEXT,
    finding_count INTEGER, worst_severity TEXT, observed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_obs_host ON website_observations(hostname);
CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
"""


def _connect(db_path=None):
    path = db_path or HISTORY_DB
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA)
    return connection


def save_assessment(report, db_path=None):
    """Store one report's summary and return its assessment id."""
    assessment = report["security_assessment"]
    capture = report["capture"]
    summary = report["summary"]
    ml = report["ml_analysis"]
    now = datetime.now(timezone.utc).isoformat()

    with closing(_connect(db_path)) as db, db:
        cursor = db.execute(
            "INSERT INTO assessments (filename, file_format, packet_count,"
            " connection_count, risk_score, posture, ml_mode, anomaly_count,"
            " generated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (capture.get("file_name"), capture.get("file_format"),
             summary["packet_count"], summary["connection_count"],
             assessment["risk_score"], assessment["posture"],
             ml.get("mode") or ml.get("status"), ml["anomaly_count"],
             report["report_metadata"]["generated_at"]),
        )
        assessment_id = cursor.lastrowid

        db.executemany(
            "INSERT INTO findings (assessment_id, connection_id, rule_id,"
            " severity, title, description, evidence_json, recommendation)"
            " VALUES (?,?,?,?,?,?,?,?)",
            [(assessment_id, f.get("connection_id"), f.get("rule_id"),
              f.get("severity"), f.get("title"), f.get("description"),
              json.dumps(f.get("evidence"), default=str),
              f.get("recommendation"))
             for f in assessment["findings"]],
        )

        for profile in website_profiles(report):
            severities = [f.get("severity") for f in profile["findings"]]
            worst = next((s for s in SEVERITY_ORDER if s in severities), None)
            db.execute(
                "INSERT INTO website_observations (assessment_id, hostname,"
                " confidence, destination_ips, connection_count, tls_versions,"
                " finding_count, worst_severity, observed_at)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (assessment_id, profile["hostname"],
                 ", ".join(profile["confidence"]),
                 ", ".join(profile["destination_ips"]),
                 len(profile["connection_ids"]),
                 ", ".join(profile["tls_versions"]),
                 len(profile["findings"]), worst, now),
            )

    return assessment_id


def _rows(query, params=(), db_path=None):
    with closing(_connect(db_path)) as db:
        return [dict(row) for row in db.execute(query, params)]


def list_assessments(db_path=None):
    return _rows("SELECT * FROM assessments ORDER BY assessment_id DESC",
                 db_path=db_path)


def get_findings(assessment_id, db_path=None):
    return _rows("SELECT * FROM findings WHERE assessment_id = ?",
                 (assessment_id,), db_path)


def list_websites(db_path=None):
    return _rows(
        "SELECT hostname, COUNT(DISTINCT assessment_id) AS assessments,"
        " SUM(connection_count) AS connections, SUM(finding_count) AS findings,"
        " MIN(observed_at) AS first_seen, MAX(observed_at) AS last_seen"
        " FROM website_observations GROUP BY hostname ORDER BY hostname",
        db_path=db_path)


def website_history(hostname, db_path=None):
    return _rows(
        "SELECT o.*, a.filename, a.risk_score FROM website_observations o"
        " JOIN assessments a USING (assessment_id)"
        " WHERE o.hostname = ? ORDER BY o.observation_id DESC",
        (hostname,), db_path)


def delete_assessment(assessment_id, db_path=None):
    with closing(_connect(db_path)) as db, db:
        db.execute("DELETE FROM assessments WHERE assessment_id = ?",
                   (assessment_id,))
