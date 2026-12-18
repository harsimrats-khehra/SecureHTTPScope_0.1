from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


OUTPUT = Path(__file__).parent

ca_cert = x509.load_pem_x509_certificate(
    (OUTPUT / "test_root_ca.pem").read_bytes()
)

ca_key = serialization.load_pem_private_key(
    (OUTPUT / "test_root_ca_key.pem").read_bytes(),
    password=None,
)

server_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)

now = datetime.now(timezone.utc)

server_name = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
])

expired_cert = (
    x509.CertificateBuilder()
    .subject_name(server_name)
    .issuer_name(ca_cert.subject)
    .public_key(server_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(days=10))
    .not_valid_after(now - timedelta(days=5))
    .add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
        ]),
        critical=False,
    )
    .add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True,
    )
    .add_extension(
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
        critical=False,
    )
    .add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(
            ca_key.public_key()
        ),
        critical=False,
    )
    .sign(ca_key, hashes.SHA256())
)

(OUTPUT / "test_expired_server.pem").write_bytes(
    expired_cert.public_bytes(serialization.Encoding.PEM)
)

print("Expired test certificate generated successfully.")