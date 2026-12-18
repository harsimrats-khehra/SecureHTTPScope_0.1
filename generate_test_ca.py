from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


OUTPUT = Path(__file__).parent

# Generate a private key for the test CA.
ca_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)

ca_name = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, "SecureHTTPScope Test Root CA"),
])

now = datetime.now(timezone.utc)

# Create a self-signed root CA certificate.
ca_cert = (
    x509.CertificateBuilder()
    .subject_name(ca_name)
    .issuer_name(ca_name)
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(minutes=5))
    .not_valid_after(now + timedelta(days=365))
    .add_extension(
        x509.BasicConstraints(ca=True, path_length=1),
        critical=True,
    )
    .add_extension(
        x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=None,
            decipher_only=None,
        ),
        critical=True,
    )
    .add_extension(
        x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
        critical=False,
    )
    .sign(ca_key, hashes.SHA256())
)

# Save the CA certificate and private key.
(OUTPUT / "test_root_ca.pem").write_bytes(
    ca_cert.public_bytes(serialization.Encoding.PEM)
)

(OUTPUT / "test_root_ca_key.pem").write_bytes(
    ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
)

print("Test root CA generated successfully.")
print("Certificate: test_root_ca.pem")
print("Private key: test_root_ca_key.pem")