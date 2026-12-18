
from pathlib import Path

from analyzer.pki_validator import check_ocsp_status

from analyzer.pki_validator import check_crl_status

from analyzer.pki_validator import get_revocation_endpoints

from cryptography.x509 import ReasonFlags

from cryptography.x509 import ocsp

import pytest

from cryptography.hazmat.primitives.serialization import Encoding

from analyzer.pki_validator import verify_server_certificate


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def trusted_ca():
    return (ROOT / "test_root_ca.pem").read_bytes()


@pytest.fixture
def signed_certificate():
    return (ROOT / "test_server_signed.pem").read_bytes()


@pytest.fixture
def expired_certificate():
    return (ROOT / "test_expired_server.pem").read_bytes()


@pytest.fixture
def self_signed_certificate():
    return (ROOT / "test_server_cert_pki.pem").read_bytes()


def test_trusted_ca_signed_certificate(
    signed_certificate,
    trusted_ca,
):
    result = verify_server_certificate(
        signed_certificate,
        "localhost",
        trusted_ca_certificates=[trusted_ca],
    )
    

    assert result["success"] is True
    assert result["trusted"] is True
    assert result["status"] == "trusted"
    assert result["chain_length"] == 2


def test_hostname_mismatch(
    signed_certificate,
    trusted_ca,
):
    result = verify_server_certificate(
        signed_certificate,
        "example.com",
        trusted_ca_certificates=[trusted_ca],
    )

    assert result["success"] is True
    assert result["trusted"] is False
    assert result["status"] == "untrusted"


def test_ip_address_verification(
    signed_certificate,
    trusted_ca,
):
    result = verify_server_certificate(
        signed_certificate,
        "127.0.0.1",
        trusted_ca_certificates=[trusted_ca],
    )

    assert result["trusted"] is True
    assert result["status"] == "trusted"


def test_expired_certificate(
    expired_certificate,
    trusted_ca,
):
    result = verify_server_certificate(
        expired_certificate,
        "localhost",
        trusted_ca_certificates=[trusted_ca],
    )

    assert result["success"] is True
    assert result["trusted"] is False
    assert result["status"] == "untrusted"


def test_self_signed_certificate_rejected(
    self_signed_certificate,
):
    result = verify_server_certificate(
        self_signed_certificate,
        "localhost",
    )

    assert result["success"] is True
    assert result["trusted"] is False
    assert result["status"] == "untrusted"


def test_missing_certificate():
    result = verify_server_certificate(
        None,
        "localhost",
    )

    assert result["success"] is False
    assert result["status"] == "not_available"


def test_invalid_hostname(
    signed_certificate,
    trusted_ca,
):
    result = verify_server_certificate(
        signed_certificate,
        "",
        trusted_ca_certificates=[trusted_ca],
    )

    assert result["success"] is False
    assert result["status"] == "invalid_hostname"


def test_malformed_certificate():
    result = verify_server_certificate(
        b"invalid-certificate-data",
        "localhost",
    )

    assert result["success"] is False
    assert result["status"] == "verification_error"


def test_direct_root_signed_certificate_needs_no_intermediate(
    signed_certificate,
    trusted_ca,
):
    result = verify_server_certificate(
        signed_certificate,
        "localhost",
        intermediate_certificates=[],
        trusted_ca_certificates=[trusted_ca],
    )

    assert result["success"] is True
    assert result["trusted"] is True
    assert result["status"] == "trusted"
    assert result["chain_length"] == 2


def test_invalid_intermediate_certificate(
    signed_certificate,
    trusted_ca,
):
    result = verify_server_certificate(
        signed_certificate,
        "localhost",
        intermediate_certificates=[b"invalid-certificate"],
        trusted_ca_certificates=[trusted_ca],
    )

    assert result["success"] is False
    assert result["status"] == "verification_error"


def test_negative_max_chain_depth(
    signed_certificate,
    trusted_ca,
):
    result = verify_server_certificate(
        signed_certificate,
        "localhost",
        max_chain_depth=-1,
        trusted_ca_certificates=[trusted_ca],
    )

    assert result["success"] is False
    assert result["status"] == "invalid_configuration"

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


@pytest.fixture
def intermediate_certificate_chain():
    """Generate a genuine Root -> Intermediate -> Server chain."""

    now = datetime.now(timezone.utc)

    # Generate private keys.
    root_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    intermediate_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    server_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # Certificate identities.
    root_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "SecureHTTPScope Test Root CA"),
    ])

    intermediate_name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "SecureHTTPScope Test Intermediate CA",
        ),
    ])

    server_name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "localhost",
        ),
    ])

    # Root CA certificate.
    root_certificate = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=1),
            critical=True,
        )
        .add_extension(
    x509.SubjectKeyIdentifier.from_public_key(
        root_key.public_key()
    ),
    critical=False,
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
        .sign(root_key, hashes.SHA256())
    )

    # Intermediate CA certificate.
    intermediate_certificate = (
        x509.CertificateBuilder()
        .subject_name(intermediate_name)
        .issuer_name(root_name)
        .public_key(intermediate_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=180))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True,
        )
        .add_extension(
    x509.SubjectKeyIdentifier.from_public_key(
        intermediate_key.public_key()
    ),
    critical=False,
)
.add_extension(
    x509.AuthorityKeyIdentifier.from_issuer_public_key(
        root_key.public_key()
    ),
    critical=False,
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
        .sign(root_key, hashes.SHA256())
    )

    # Server certificate.
    server_certificate = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(intermediate_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
    x509.AuthorityKeyIdentifier.from_issuer_public_key(
        intermediate_key.public_key()
    ),
    critical=False,
)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
            ]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
            ]),
            critical=False,
        )
        .sign(intermediate_key, hashes.SHA256())
    )

    return {
    "root": root_certificate.public_bytes(Encoding.PEM),
    "intermediate": intermediate_certificate.public_bytes(Encoding.PEM),
    "server": server_certificate.public_bytes(Encoding.PEM),
    "root_key": root_key,
}

def test_valid_intermediate_certificate_chain(
    intermediate_certificate_chain,
):
    chain = intermediate_certificate_chain

    result = verify_server_certificate(
        chain["server"],
        "localhost",
        intermediate_certificates=[chain["intermediate"]],
        trusted_ca_certificates=[chain["root"]],
    )


    assert result["success"] is True
    assert result["trusted"] is True
    assert result["status"] == "trusted"
    assert result["chain_length"] == 3


def test_server_certificate_rejected_when_intermediate_missing(
    intermediate_certificate_chain,
):
    chain = intermediate_certificate_chain

    result = verify_server_certificate(
        chain["server"],
        "localhost",
        intermediate_certificates=[],
        trusted_ca_certificates=[chain["root"]],
    )

    assert result["success"] is True
    assert result["trusted"] is False
    assert result["status"] == "untrusted"


def test_intermediate_signed_by_wrong_root_is_rejected(
    intermediate_certificate_chain,
):
    chain = intermediate_certificate_chain

    # Generate an unrelated root CA.
    wrong_root_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    wrong_root_name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "Untrusted Test Root CA",
        ),
    ])

    wrong_root_certificate = (
        x509.CertificateBuilder()
        .subject_name(wrong_root_name)
        .issuer_name(wrong_root_name)
        .public_key(wrong_root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(
            datetime.now(timezone.utc) - timedelta(days=1)
        )
        .not_valid_after(
            datetime.now(timezone.utc) + timedelta(days=365)
        )
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=1),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                wrong_root_key.public_key()
            ),
            critical=False,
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
        .sign(wrong_root_key, hashes.SHA256())
    )

    result = verify_server_certificate(
        chain["server"],
        "localhost",
        intermediate_certificates=[chain["intermediate"]],
        trusted_ca_certificates=[
            wrong_root_certificate.public_bytes(Encoding.PEM)
        ],
    )

    assert result["success"] is True
    assert result["trusted"] is False
    assert result["status"] == "untrusted"


def test_intermediate_without_ca_constraints_is_rejected(
    intermediate_certificate_chain,
):
    chain = intermediate_certificate_chain

    root_certificate = x509.load_pem_x509_certificate(
        chain["root"]
    )

    legitimate_intermediate = x509.load_pem_x509_certificate(
        chain["intermediate"]
    )

    # Re-create the intermediate with CA:FALSE,
    # but sign it using the genuine trusted root key.
    invalid_intermediate = (
        x509.CertificateBuilder()
        .subject_name(legitimate_intermediate.subject)
        .issuer_name(root_certificate.subject)
        .public_key(legitimate_intermediate.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(
            datetime.now(timezone.utc) - timedelta(days=1)
        )
        .not_valid_after(
            datetime.now(timezone.utc) + timedelta(days=180)
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                legitimate_intermediate.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                chain["root_key"].public_key()
            ),
            critical=False,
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
        .sign(chain["root_key"], hashes.SHA256())
    )

    result = verify_server_certificate(
        chain["server"],
        "localhost",
        intermediate_certificates=[
            invalid_intermediate.public_bytes(Encoding.PEM)
        ],
        trusted_ca_certificates=[chain["root"]],
    )

    assert result["success"] is True
    assert result["trusted"] is False
    assert result["status"] == "untrusted"


def test_intermediate_chain_exceeding_max_depth_is_rejected(
    intermediate_certificate_chain,
):
    chain = intermediate_certificate_chain

    result = verify_server_certificate(
        chain["server"],
        "localhost",
        intermediate_certificates=[chain["intermediate"]],
        max_chain_depth=0,
        trusted_ca_certificates=[chain["root"]],
    )

    assert result["success"] is True
    assert result["trusted"] is False
    assert result["status"] == "untrusted"

def test_revocation_endpoints_missing():
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "example.com"
        )
    ])

    certificate = x509.CertificateBuilder().subject_name(
        name
    ).issuer_name(
        name
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.now(timezone.utc)
    ).not_valid_after(
        datetime.now(timezone.utc) + timedelta(days=30)
    ).sign(
        key,
        hashes.SHA256()
    )

    result = get_revocation_endpoints(
        certificate.public_bytes(Encoding.PEM)
    )

    assert result == {
        "crl_urls": [],
        "ocsp_urls": [],
    }

    def test_revocation_endpoints_missing():
        key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "example.com"
        )
    ])

    certificate = x509.CertificateBuilder().subject_name(
        name
    ).issuer_name(
        name
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.now(timezone.utc)
    ).not_valid_after(
        datetime.now(timezone.utc) + timedelta(days=30)
    ).sign(
        key,
        hashes.SHA256()
    )

    result = get_revocation_endpoints(
        certificate.public_bytes(Encoding.PEM)
    )

    assert result == {
        "crl_urls": [],
        "ocsp_urls": [],
    }
def test_crl_detects_revoked_certificate():
    ca_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    ca_name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "Test CA",
        )
    ])

    now = datetime.now(timezone.utc)

    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    server = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(
                NameOID.COMMON_NAME,
                "localhost",
            )
        ]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )

    revoked_certificate = (
        x509.RevokedCertificateBuilder()
        .serial_number(server.serial_number)
        .revocation_date(now - timedelta(minutes=5))
        .build()
    )

    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - timedelta(minutes=10))
        .next_update(now + timedelta(days=1))
        .add_revoked_certificate(revoked_certificate)
        .sign(ca_key, hashes.SHA256())
    )

    result = check_crl_status(
        server.public_bytes(Encoding.PEM),
        ca.public_bytes(Encoding.PEM),
        crl.public_bytes(Encoding.PEM),
    )

    assert result["status"] == "revoked"

def test_crl_accepts_certificate_not_in_crl() :
    ca_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    ca_name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "Test CA",
        )
    ])

    now = datetime.now(timezone.utc)

    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    server = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(
                NameOID.COMMON_NAME,
                "localhost",
            )
        ]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )

    revoked_certificate = (
        x509.RevokedCertificateBuilder()
        .serial_number(server.serial_number)
        .revocation_date(now - timedelta(minutes=5))
        .build()
    )

    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - timedelta(minutes=10))
        .next_update(now + timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )

    result = check_crl_status(
        server.public_bytes(Encoding.PEM),
        ca.public_bytes(Encoding.PEM),
        crl.public_bytes(Encoding.PEM),
    )

    assert result["status"] == "good"

def test_ocsp_detects_good_certificate():
    ca_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "OCSP Test CA")
    ])

    now = datetime.now(timezone.utc)

    issuer = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    server = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost")
        ]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )

    response = (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert=server,
            issuer=issuer,
            algorithm=hashes.SHA256(),
            cert_status=ocsp.OCSPCertStatus.GOOD,
            this_update=now - timedelta(minutes=5),
            next_update=now + timedelta(hours=1),
            revocation_time=None,
            revocation_reason=None,
        )
        .responder_id(
            ocsp.OCSPResponderEncoding.NAME,
            issuer,
        )
        .sign(ca_key, hashes.SHA256())
    )

    result = check_ocsp_status(
        server.public_bytes(Encoding.PEM),
        issuer.public_bytes(Encoding.PEM),
        response.public_bytes(Encoding.DER),
    )

    assert result["status"] == "good"

def test_ocsp_detects_revoked_certificate():   
    ca_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "OCSP Test CA")
    ])

    now = datetime.now(timezone.utc)

    issuer = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    server = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost")
        ]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )

    response = (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert=server,
            issuer=issuer,
            algorithm=hashes.SHA256(),
            cert_status=ocsp.OCSPCertStatus.REVOKED,
            this_update=now - timedelta(minutes=5),
            next_update=now + timedelta(hours=1),
            revocation_time=now - timedelta(minutes=10),
            revocation_reason=x509.ReasonFlags.key_compromise,
        )
        .responder_id(
            ocsp.OCSPResponderEncoding.NAME,
            issuer,
        )
        .sign(ca_key, hashes.SHA256())
    )

    result = check_ocsp_status(
        server.public_bytes(Encoding.PEM),
        issuer.public_bytes(Encoding.PEM),
        response.public_bytes(Encoding.DER),
    )

    assert result["status"] == "revoked"

def test_ocsp_returns_unknown_certificate_status():
    ca_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "OCSP Test CA")
    ])

    now = datetime.now(timezone.utc)

    issuer = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    server = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost")
        ]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )

    response = (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert=server,
            issuer=issuer,
            algorithm=hashes.SHA256(),
            cert_status=ocsp.OCSPCertStatus.UNKNOWN,
            this_update=now - timedelta(minutes=5),
            next_update=now + timedelta(hours=1),
            revocation_time=None,
            revocation_reason=None,
        )
        .responder_id(
            ocsp.OCSPResponderEncoding.NAME,
            issuer,
        )
        .sign(ca_key, hashes.SHA256())
    )

    result = check_ocsp_status(
        server.public_bytes(Encoding.PEM),
        issuer.public_bytes(Encoding.PEM),
        response.public_bytes(Encoding.DER),
    )

    assert result["status"] == "unknown"



