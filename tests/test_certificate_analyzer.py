
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from analyzer.certificate_analyzer import (
    analyze_certificate,
    analyze_capture_certificates,
)


def create_test_certificate(
    key_size=2048,
    not_before=None,
    not_after=None,
):
    """Generate a self-signed certificate for testing."""

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    if not_before is None:
        not_before = now - timedelta(days=1)

    if not_after is None:
        not_after = now + timedelta(days=30)

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )

    subject = issuer = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "example.test",
        ),
    ])

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("example.test"),
                x509.DNSName("www.example.test"),
            ]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    return certificate


def test_analyze_valid_der_certificate():
    certificate = create_test_certificate()

    der_data = certificate.public_bytes(
        serialization.Encoding.DER
    )

    result = analyze_certificate(der_data)

    assert result["success"] is True
    assert result["status"] == "analyzed"
    assert result["subject"] == "CN=example.test"
    assert result["public_key"]["algorithm"] == "RSA"
    assert result["public_key"]["key_size"] == 2048
    assert result["signature"]["hash_algorithm"] == "sha256"
    assert result["validity"]["is_expired"] is False
    assert result["warnings"] == []


def test_analyze_valid_pem_certificate():
    certificate = create_test_certificate()

    pem_data = certificate.public_bytes(
        serialization.Encoding.PEM
    )

    result = analyze_certificate(pem_data)

    assert result["success"] is True
    assert result["status"] == "analyzed"
    assert result["subject"] == "CN=example.test"


def test_missing_certificate_data():
    result = analyze_certificate(None)

    assert result["success"] is False
    assert result["status"] == "not_available"


def test_invalid_certificate_data():
    result = analyze_certificate(b"invalid certificate data")

    assert result["success"] is False
    assert result["status"] == "parse_error"


def test_expired_certificate_warning():
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    certificate = create_test_certificate(
        not_before=now - timedelta(days=60),
        not_after=now - timedelta(days=30),
    )

    der_data = certificate.public_bytes(
        serialization.Encoding.DER
    )

    result = analyze_certificate(der_data)

    assert result["success"] is True
    assert result["validity"]["is_expired"] is True
    assert "Certificate has expired." in result["warnings"]


def test_weak_rsa_key_warning():
    certificate = create_test_certificate(key_size=1024)

    der_data = certificate.public_bytes(
        serialization.Encoding.DER
    )

    result = analyze_certificate(der_data)

    assert result["success"] is True
    assert result["public_key"]["key_size"] == 1024
    assert (
        "RSA public key is smaller than 2048 bits."
        in result["warnings"]
    )


def test_capture_certificate_analysis(monkeypatch):
    certificate = create_test_certificate()

    der_data = certificate.public_bytes(
        serialization.Encoding.DER
    )

    from analyzer import packet_parser

    def mock_extract_certificates(capture_file):
        return {
            "success": True,
            "message": "Test extraction successful.",
            "total_certificates": 1,
            "certificates": [
                {
                    "frame_number": "10",
                    "certificate_index": 1,
                    "der_hex": der_data.hex(),
                    "size_bytes": len(der_data),
                }
            ],
        }

    monkeypatch.setattr(
        packet_parser,
        "extract_certificates",
        mock_extract_certificates,
    )

    result = analyze_capture_certificates("test.pcapng")

    assert result["success"] is True
    assert result["total_certificates"] == 1

    analyzed = result["analyzed_certificates"][0]

    assert analyzed["frame_number"] == "10"
    assert analyzed["size_bytes"] == len(der_data)
    assert analyzed["analysis"]["success"] is True
    assert analyzed["analysis"]["subject"] == "CN=example.test"

def install_mock_capture(monkeypatch, der_data, certificates=None):
    """Mock certificate extraction and PKI verification."""

    from analyzer import packet_parser, pki_validator

    if certificates is None:
        certificates = [{
            "frame_number": "10",
            "certificate_index": 1,
            "der_hex": der_data.hex(),
            "size_bytes": len(der_data),
        }]

    monkeypatch.setattr(
        packet_parser,
        "extract_certificates",
        lambda capture_file: {
            "success": True,
            "message": "Mock extraction successful.",
            "total_certificates": len(certificates),
            "certificates": certificates,
        },
    )

    monkeypatch.setattr(
        pki_validator,
        "verify_server_certificate",
        lambda **kwargs: {
            "success": True,
            "status": "trusted",
            "trusted": True,
            "hostname": kwargs["hostname"],
            "message": "Mock verification successful.",
        },
    )


def create_tls_packet(
    frame="10",
    stream="3",
    source_ip="127.0.0.1",
    source_port="8443",
    destination_ip="127.0.0.1",
    destination_port="49279",
    sni=None,
):
    """Create a mock packet belonging to a TLS connection."""

    return {
        "frame.number": frame,
        "tcp.stream": stream,
        "ip.src": source_ip,
        "ip.dst": destination_ip,
        "tcp.srcport": source_port,
        "tcp.dstport": destination_port,
        "tls.handshake.extensions_server_name": sni,
    }


def create_tls_connection(stream="3"):
    """Create a mock TLS connection with identified server role."""

    return {
        "connection_id": str(("TCP", stream)),
        "handshake_roles": {
            "status": "identified",
            "server": {
                "ip": "127.0.0.1",
                "port": "8443",
            },
        },
    }
def test_certificate_correlation_uses_observed_server_ip(monkeypatch):
    certificate = create_test_certificate()
    der_data = certificate.public_bytes(serialization.Encoding.DER)

    install_mock_capture(monkeypatch, der_data)

    packets = [
        create_tls_packet(),
    ]

    connections = [
        create_tls_connection(),
    ]

    result = analyze_capture_certificates(
        "test.pcapng",
        packets=packets,
        tls_connections=connections,
    )

    analyzed = result["analyzed_certificates"][0]

    assert analyzed["tls_connection_id"] == "('TCP', '3')"
    assert analyzed["expected_identity"] == "127.0.0.1"
    assert analyzed["identity_source"] == "observed_server_ip"
    assert analyzed["identity_status"] == "identified"
    assert analyzed["pki_verification"]["trusted"] is True


def test_certificate_correlation_uses_sni(monkeypatch):
    certificate = create_test_certificate()
    der_data = certificate.public_bytes(serialization.Encoding.DER)

    install_mock_capture(monkeypatch, der_data)

    packets = [
        create_tls_packet(sni=None),
        create_tls_packet(
            frame="9",
            source_port="49279",
            destination_port="8443",
            sni="example.test",
        ),
    ]

    connections = [
        create_tls_connection(),
    ]

    result = analyze_capture_certificates(
        "test.pcapng",
        packets=packets,
        tls_connections=connections,
    )

    analyzed = result["analyzed_certificates"][0]

    assert analyzed["expected_identity"] == "example.test"
    assert analyzed["identity_source"] == "tls_sni"
    assert analyzed["identity_status"] == "identified"

def test_certificate_correlation_rejects_ambiguous_connections(monkeypatch):
    certificate = create_test_certificate()
    der_data = certificate.public_bytes(serialization.Encoding.DER)

    install_mock_capture(monkeypatch, der_data)

    packets = [
        create_tls_packet(stream="3"),
        create_tls_packet(stream="4"),
    ]

    connections = [
        create_tls_connection(stream="3"),
        create_tls_connection(stream="4"),
    ]

    result = analyze_capture_certificates(
        "test.pcapng",
        packets=packets,
        tls_connections=connections,
    )

    analyzed = result["analyzed_certificates"][0]

    assert analyzed["identity_status"] == "ambiguous"
    assert analyzed["expected_identity"] is None
    assert analyzed["pki_verification"]["status"] == "not_available"


def test_certificate_correlation_rejects_wrong_direction(monkeypatch):
    certificate = create_test_certificate()
    der_data = certificate.public_bytes(serialization.Encoding.DER)

    install_mock_capture(monkeypatch, der_data)

    packets = [
        create_tls_packet(
            source_port="49279",
            destination_port="8443",
        ),
    ]

    connections = [
        create_tls_connection(),
    ]

    result = analyze_capture_certificates(
        "test.pcapng",
        packets=packets,
        tls_connections=connections,
    )

    analyzed = result["analyzed_certificates"][0]

    assert analyzed["tls_connection_id"] == "('TCP', '3')"
    assert analyzed["identity_status"] == "not_available"
    assert analyzed["pki_verification"]["status"] == "not_available"
    assert "direction" in analyzed["pki_verification"]["message"]
def test_certificate_chain_marks_intermediate_correctly(monkeypatch):
    certificate = create_test_certificate()
    der_data = certificate.public_bytes(serialization.Encoding.DER)

    certificates = [
        {
            "frame_number": "10",
            "certificate_index": 1,
            "der_hex": der_data.hex(),
            "size_bytes": len(der_data),
        },
        {
            "frame_number": "10",
            "certificate_index": 2,
            "der_hex": der_data.hex(),
            "size_bytes": len(der_data),
        },
    ]

    install_mock_capture(
        monkeypatch,
        der_data,
        certificates=certificates,
    )

    packets = [create_tls_packet()]

    connections = [create_tls_connection()]

    result = analyze_capture_certificates(
        "test.pcapng",
        packets=packets,
        tls_connections=connections,
    )

    analyzed = result["analyzed_certificates"]

    assert len(analyzed) == 2

    # First certificate is treated as the leaf.
    assert analyzed[0]["pki_verification"]["status"] == "trusted"

    # Remaining certificates are treated as intermediates.
    assert analyzed[1]["pki_verification"]["status"] == "intermediate"
    assert analyzed[1]["expected_identity"] is None