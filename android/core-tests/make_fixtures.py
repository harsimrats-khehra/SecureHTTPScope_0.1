"""Record real TLS handshake bytes from OpenSSL into hex fixtures (needs openssl)."""
import socket, subprocess, sys, tempfile, threading, time
from pathlib import Path

OUT = Path(__file__).parent / "fixtures"
OUT.mkdir(exist_ok=True)


def record(version_flag, name, tmp):
    server = subprocess.Popen(
        ["openssl", "s_server", "-accept", "19443", "-cert", f"{tmp}/c.pem",
         "-key", f"{tmp}/k.pem", "-www", version_flag],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.7)
    listener = socket.socket(); listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 19444)); listener.listen(1)
    data = {"c": b"", "s": b""}

    def proxy():
        client, _ = listener.accept()
        upstream = socket.create_connection(("127.0.0.1", 19443))

        def pump(src, dst, key):
            try:
                while len(data[key]) < 12000:
                    chunk = src.recv(4096)
                    if not chunk:
                        break
                    data[key] += chunk
                    dst.sendall(chunk)
            except OSError:
                pass
        t = threading.Thread(target=pump, args=(upstream, client, "s")); t.start()
        pump(client, upstream, "c"); t.join(timeout=3)

    thread = threading.Thread(target=proxy); thread.start()
    subprocess.run(["openssl", "s_client", "-connect", "127.0.0.1:19444",
                    "-servername", "localhost", version_flag],
                   input=b"GET / HTTP/1.0\r\n\r\n", capture_output=True, timeout=10)
    thread.join(timeout=5); server.kill(); listener.close()
    (OUT / f"{name}_client.hex").write_text(data["c"][:2000].hex())
    (OUT / f"{name}_server.hex").write_text(data["s"].hex())
    print(name, len(data["c"]), len(data["s"]))


with tempfile.TemporaryDirectory() as tmp:
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", f"{tmp}/k.pem", "-out", f"{tmp}/c.pem", "-days", "3650",
                    "-subj", "/CN=localhost"], check=True, capture_output=True)
    record("-tls1_3", "tls13", tmp)
    record("-tls1_2", "tls12", tmp)
