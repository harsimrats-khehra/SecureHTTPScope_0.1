
import http.server
import ssl


server = http.server.HTTPServer(
    ("127.0.0.1", 8443),
    http.server.SimpleHTTPRequestHandler,
)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.maximum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
  certfile="test_server_cert_pki.pem",
keyfile="test_server_key_pki.pem",
)

server.socket = context.wrap_socket(
    server.socket,
    server_side=True,
)

print("Local TLS 1.2 server running at https://127.0.0.1:8443")

try:
    server.serve_forever()
except KeyboardInterrupt:
    print("Stopping test server.")
    server.server_close()
