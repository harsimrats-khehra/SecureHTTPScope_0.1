"""Central configuration. Every value can be overridden by an environment variable."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# TShark is located by analyzer.packet_parser (TSHARK_PATH, PATH, then the
# default Windows install location).
MAX_UPLOAD_MB = int(os.environ.get("SECUREHTTPSCOPE_MAX_UPLOAD_MB", "200"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024

HISTORY_DB = Path(
    os.environ.get(
        "SECUREHTTPSCOPE_HISTORY_DB",
        BASE_DIR / "data" / "history" / "history.sqlite3",
    )
)

PRODUCT_NAME = "SecureHTTPScope"
PRODUCT_VERSION = "0.3.0"
