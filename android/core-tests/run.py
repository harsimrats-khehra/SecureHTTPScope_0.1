"""Compile the Android core with plain kotlinc and run its tests (Windows/macOS/Linux).

Needs on PATH: kotlinc, java, openssl.  Usage: python android/core-tests/run.py [--update-fixture]

By default the JSON snapshot goes to a temporary file so the repo stays clean.
--update-fixture rewrites fixtures/sample_snapshot.json (used by the backend contract test).
"""
import glob
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / "app" / "src" / "main" / "java" / "com" / "securehttpscope" / "core"
PORT = "19555"


def need(tool):
    path = shutil.which(tool)
    if not path:
        sys.exit(f"'{tool}' was not found on PATH.")
    return path


def main():
    kotlinc, java, openssl = need("kotlinc"), need("java"), need("openssl")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        jar = tmp / "tests.jar"
        sources = sorted(glob.glob(str(CORE / "*.kt"))) + [str(HERE / "Tests.kt")]
        build = subprocess.run([kotlinc, *sources, "-include-runtime", "-d", str(jar)],
                               capture_output=True, text=True)
        if build.returncode != 0:
            sys.exit(build.stderr)

        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(tmp / "k.pem"), "-out", str(tmp / "c.pem"),
                        "-days", "30", "-subj", "/CN=localhost"],
                       check=True, capture_output=True)
        server = subprocess.Popen(
            [openssl, "s_server", "-accept", PORT, "-cert", str(tmp / "c.pem"),
             "-key", str(tmp / "k.pem"), "-www", "-tls1_2",
             "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(1.5)
            fixtures = HERE / "fixtures"
            snapshot = (fixtures / "sample_snapshot.json" if "--update-fixture" in sys.argv
                        else tmp / "snapshot.json")
            result = subprocess.run([java, "-jar", str(jar), str(fixtures), PORT, str(snapshot)])
            sys.exit(result.returncode)
        finally:
            server.kill()


if __name__ == "__main__":
    main()
