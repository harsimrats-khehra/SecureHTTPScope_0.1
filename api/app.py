"""
HTTP API used by the Android app.

Run behind HTTPS in any real deployment, for example:
  python -m uvicorn api.app:app --host 0.0.0.0 --port 8443 \
      --ssl-keyfile key.pem --ssl-certfile cert.pem
Set SECUREHTTPSCOPE_API_KEY so only your devices can submit metadata.
"""
import hmac
import json
import os
import tempfile
import uuid
from collections import OrderedDict
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request, Response

from analyzer.metadata_ingest import MetadataError, analyze_metadata
from api.mobile_summary import build_mobile_summary
from config import PRODUCT_VERSION
from reporting.csv_generator import generate_csv_reports
from reporting.pdf_generator import generate_pdf_report
from reporting.report_generator import build_assessment_report
from storage.history import save_assessment

MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_STORED = 25


def create_app(api_key=None, save_history=True):
    app = FastAPI(title="SecureHTTPScope API", version=PRODUCT_VERSION)
    store = OrderedDict()  # assessment id -> (result, report); memory only

    def authorize(provided):
        if api_key and not (provided and hmac.compare_digest(provided, api_key)):
            raise HTTPException(status_code=401, detail="Invalid or missing API key.")

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok", "version": PRODUCT_VERSION}

    @app.post("/api/v1/assessments")
    async def submit(request: Request, x_api_key: str | None = Header(default=None)):
        authorize(x_api_key)
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Metadata is too large.")

        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="Metadata is too large.")

        try:
            payload = json.loads(body)
            result = analyze_metadata(payload)
            report = build_assessment_report(result)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise HTTPException(status_code=400, detail="Body is not valid JSON.")
        except MetadataError as error:
            raise HTTPException(status_code=422, detail=str(error))

        identifier = uuid.uuid4().hex
        store[identifier] = (result, report)
        while len(store) > MAX_STORED:
            store.popitem(last=False)

        if save_history:
            try:
                save_assessment(report)
            except Exception:
                pass  # history is optional; never fail the assessment

        summary = build_mobile_summary(report, result)
        summary["assessment_id"] = identifier
        return summary

    def fetch(identifier):
        if identifier not in store:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return store[identifier]

    @app.get("/api/v1/assessments/{identifier}/report.pdf")
    def pdf(identifier: str, x_api_key: str | None = Header(default=None)):
        authorize(x_api_key)
        result, _ = fetch(identifier)
        with tempfile.TemporaryDirectory() as folder:
            path = generate_pdf_report(result, Path(folder) / "report.pdf")
            data = path.read_bytes()
        return Response(data, media_type="application/pdf", headers={
            "Content-Disposition": 'attachment; filename="securehttpscope-report.pdf"'})

    @app.get("/api/v1/assessments/{identifier}/findings.csv")
    def findings_csv(identifier: str, x_api_key: str | None = Header(default=None)):
        authorize(x_api_key)
        result, _ = fetch(identifier)
        with tempfile.TemporaryDirectory() as folder:
            data = generate_csv_reports(result, folder)["findings"].read_bytes()
        return Response(data, media_type="text/csv")

    return app


app = create_app(api_key=os.environ.get("SECUREHTTPSCOPE_API_KEY"))
