from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


OUTPUT = Path(__file__).parent

# Load the test CA certificate and private key.
ca_cert = x509.load_pem_x509_certificate(
    (OUTPUT / "test_root_ca.pem").read_bytes()
)

ca_key = serialization.load_pem_private_key(
    (OUTPUT / "test_root_ca_key.pem").read_bytes(),
    password=None,
)

# Generate the server's private key.
server_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)

server_name = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
])

now = datetime.now(timezone.utc)

# Issue a server certificate signed by the test CA.
server_cert = (
    x509.CertificateBuilder()
    .subject_name(server_name)
    .issuer_name(ca_cert.subject)
    .public_key(server_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(minutes=5))
    .not_valid_after(now + timedelta(days=30))
    .add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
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
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=None,
            decipher_only=None,
        ),
        critical=True,
    )
    .add_extension(
        x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()),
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

(OUTPUT / "test_server_signed.pem").write_bytes(
    server_cert.public_bytes(serialization.Encoding.PEM)
)

(OUTPUT / "test_server_signed_key.pem").write_bytes(
    server_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
)

print("CA-signed server certificate generated successfully.")
print("Certificate: test_server_signed.pem")
print("Private key: test_server_signed_key.pem")