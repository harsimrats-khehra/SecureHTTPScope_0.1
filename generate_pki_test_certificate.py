
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


# Generate a new RSA private key.
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)

subject = issuer = x509.Name([
    x509.NameAttribute(
        NameOID.COMMON_NAME,
        "localhost",
    )
])

now = datetime.now(timezone.utc).replace(tzinfo=None)

# Create a self-signed server certificate.
certificate = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(private_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(days=1))
    .not_valid_after(now + timedelta(days=30))

    # Server identity.
    .add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ip_address("127.0.0.1")),
        ]),
        critical=False,
    )

    # This is an end-entity certificate, not a CA.
    .add_extension(
        x509.BasicConstraints(
            ca=False,
            path_length=None,
        ),
        critical=True,
    )

    # Identify the certificate's public key.
    .add_extension(
        x509.SubjectKeyIdentifier.from_public_key(
            private_key.public_key()
        ),
        critical=False,
    )

    # Identify the issuer's public key.
    .add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(
            private_key.public_key()
        ),
        critical=False,
    )

    # Permit TLS server authentication.
    .add_extension(
        x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH,
        ]),
        critical=False,
    )

    # Appropriate key usage for an RSA TLS server certificate.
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

    .sign(private_key, hashes.SHA256())
)

# Save under new filenames. Existing files remain untouched.
with open("test_server_cert_pki.pem", "wb") as cert_file:
    cert_file.write(
        certificate.public_bytes(serialization.Encoding.PEM)
    )

with open("test_server_key_pki.pem", "wb") as key_file:
    key_file.write(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

print("New PKI test certificate generated.")
print("Certificate: test_server_cert_pki.pem")
print("Private key: test_server_key_pki.pem")
print("Certificate type: Self-signed TLS server certificate")
print("Key size: 2048 bits")
