
# SecureHTTPScope

SecureHTTPScope is a Python-based network traffic analysis and cybersecurity project. It analyzes PCAP/PCAPNG captures, extracts network and TLS information, identifies hostnames using DNS and TLS SNI evidence, applies security rules, and detects anomalous traffic using machine learning.

## Features

- PCAP and PCAPNG capture validation.
- Packet extraction using Wireshark TShark.
- TCP, UDP, TLS, DNS and QUIC metadata extraction.
- Connection-level feature extraction.
- DNS query and response correlation.
- Hostname identification using TLS SNI and DNS evidence.
- Hostname-specific PCAPNG export using Wireshark Editcap.
- Separate unknown and unassigned traffic captures.
- Rule-based security analysis.
- Traffic aggregation into time windows.
- Local Isolation Forest anomaly detection (exploratory within one capture unless a compatible baseline has been trained).
- JSON, PDF and CSV assessment reports (Python API; no dashboard yet).
- Automated tests using pytest.

## Architecture

```text
PCAP / PCAPNG Input
        |
        v
Capture Validation
        |
        v
Packet Extraction (TShark)
        |
        v
Connection Feature Extraction
        |
        +-----------------------+
        |                       |
        v                       v
    DNS Tracking          Security Rules
        |
        v
Hostname Identification
(TLS SNI + DNS Evidence)
        |
        v
Optional Packet Separation
        |
        +-----------------------+
        |                       |
        v                       v
Hostname PCAPNG Files     Unknown / Unassigned
        |
        v
Traffic Aggregation
        |
        v
Local ML Anomaly Detection
```

## Technology Stack

- Python
- Wireshark / TShark / Editcap
- Pytest
- Pandas and Scikit-learn (where used by the ML service)
- Streamlit (planned dashboard integration)

## Project Structure

```text
prooject/
├── app.py                 Streamlit dashboard entry point
├── config.py              Limits, paths and version (env-overridable)
├── analyzer/              Capture validation, TShark parsing, TLS, PKI,
│                          DNS, websites, rules, aggregation, ML, pipeline
├── reporting/             JSON, PDF and CSV reports, shared summaries
├── dashboard/             One module per dashboard page
├── storage/history.py     SQLite assessment history (summaries only)
├── samples/               Demo capture (local TLS 1.1/1.2/1.3 handshakes)
└── tests/                 pytest suite
```

## Requirements

- Python 3.10 or newer.
- Wireshark installed with TShark and Editcap.
- Python virtual environment.

## Installation

Clone the repository:

```bash
git clone https://github.com/harsimrats-khehra/prooject.git
cd prooject
```

Create and activate a virtual environment on Windows:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

Ensure Wireshark executables are accessible:

```powershell
tshark --version
editcap --version
```

If they are not in PATH, configure their executable paths in the project environment or application configuration.

## Dashboard

```powershell
python -m streamlit run app.py
```

Open the Capture analysis page, upload a PCAP/PCAPNG file (or press *Analyze bundled demo capture*), then use the sidebar: Overview, TLS security, Certificates, Website profiles, Traffic analytics, AI anomaly detection, Reports and History. The upload is deleted after analysis; History stores summaries only.

Settings (environment variables): `TSHARK_PATH`, `SECUREHTTPSCOPE_MAX_UPLOAD_MB` (default 200), `SECUREHTTPSCOPE_HISTORY_DB`.

## Usage

Run the complete analysis pipeline:

```python
from analyzer.pipeline import run_analysis

result = run_analysis("example.pcapng")

print(result["success"])
print(result["packet_count"])
print(result["connection_count"])
print(result["website_identification"])
```

### Enable hostname-based packet separation

```python
from analyzer.pipeline import run_analysis

result = run_analysis(
    "example.pcapng",
    separate_by_hostname=True,
    output_directory="captures",
)

print(result["separation"])
```

The output directory may contain:

```text
captures/
├── example.com.pcapng
├── google.com.pcapng
├── unknown.pcapng
└── unassigned.pcapng
```

These filenames are illustrative. Actual files depend on the hostnames observed in the capture.

## Hostname Identification

Hostname identification uses two evidence levels:

1. **Identified:** A hostname is observed directly through TLS Server Name Indication (SNI).
2. **Probable:** A unique hostname-to-IP mapping is observed through correlated DNS responses.
3. **Unknown:** Evidence is missing or ambiguous.

Traffic that cannot be associated with an IP-based connection is classified as unassigned.

DNS caching, encrypted DNS, TLS Encrypted Client Hello, QUIC, shared hosting and incomplete captures can limit hostname visibility. Consequently, SecureHTTPScope does not guarantee identification of every website or hostname.

## Machine Learning

A local Isolation Forest analyzes connection-level flows using 11 features. Without a compatible baseline it reports relative outliers within the current capture. Anomaly scores are not probabilities and do not affect the rule-based risk score. No external API is required.

## Running Tests

Run the complete test suite:

```powershell
python -m pytest tests/ -q
```

## Android app and API

`android/` holds a Kotlin/Compose app that monitors connection metadata through a visible, user-controlled VPN service (auto-start with manual Pause/Stop). `api/` is the server it talks to (`python -m uvicorn api.app:app`). Android sessions use the same rules, PKI validation, ML and reports as PCAP analysis. See `android/README.md`, including exactly which parts were tested and which were not.

## Current Development Status

Implemented and tested (`python run_all_tests.py`):

- Capture validation (extension, signature, size limit) and TShark packet extraction.
- Connection features, TLS analysis, certificate extraction and PKI chain validation.
- CRL/OCSP helpers (revocation stays `not_checked` without verified evidence).
- DNS tracking, website identification, hostname packet separation.
- Rule engine TLS-001 to TLS-007, project-defined risk score.
- Traffic aggregation and local Isolation Forest anomaly detection (exploratory unless a baseline is trained).
- JSON, PDF and CSV reports; Streamlit dashboard; SQLite history.
- Android metadata API (FastAPI) with API-key auth, size limits and validation.
- Android core in Kotlin (packet/TLS/DNS parsing, user-space relay, collector), tested on a JVM against real OpenSSL traffic.

Written but not compiled or run (no Android SDK or device was available):

- The Android app shell: Gradle build, VPN service, notification, boot receiver, Compose screens.

Not implemented:

- A validated known-good ML baseline.
- Online CRL/OCSP retrieval (deliberately not done during passive analysis).
- Separate `invalid` and `incomplete evidence` PKI outcomes (reported as `untrusted` with the validator's message).
- Time-window traffic charts for Android sessions.

## Known limits

TLS 1.3, QUIC, Encrypted Client Hello, encrypted DNS and partial captures hide information. Missing data is reported as missing, never as a vulnerability. ML anomaly scores are not probabilities and not evidence of an attack. The risk score is a project-defined heuristic.

## Disclaimer

SecureHTTPScope is an educational cybersecurity project intended for authorized network analysis. Use it only on network traffic you have permission to inspect.

## Generating reports

```python
from analyzer.pipeline import run_analysis
from reporting.csv_generator import generate_csv_reports
from reporting.pdf_generator import generate_pdf_report
from reporting.report_generator import generate_json_report

result = run_analysis("capture.pcapng")

if result["success"]:
    generate_json_report(result, "reports/report.json")
    generate_pdf_report(result, "reports/report.pdf")
    generate_csv_reports(result, "reports")
```
