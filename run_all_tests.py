"""Run every automated test layer: python run_all_tests.py"""
import shutil
import subprocess
import sys

code = subprocess.call([sys.executable, "-m", "pytest", "tests/", "-q"])
if shutil.which("kotlinc") and shutil.which("java") and shutil.which("openssl"):
    code = subprocess.call([sys.executable, "android/core-tests/run.py"]) or code
else:
    print("kotlinc/java/openssl not found: skipped the Android core tests.")
sys.exit(code)
