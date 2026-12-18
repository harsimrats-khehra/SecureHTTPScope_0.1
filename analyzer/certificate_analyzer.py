from cryptography.exceptions import UnsupportedAlgorithm
from datetime import datetime, timezone


from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    ed448,
    rsa,
)
from cryptography.x509.oid import ExtensionOID


def _get_public_key_details(public_key):
    """Return the public-key algorithm and key size."""

    if isinstance(public_key, rsa.RSAPublicKey):
        return {
            "algorithm": "RSA",
            "key_size": public_key.key_size,
        }

    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return {
            "algorithm": "EC",
            "key_size": public_key.key_size,
            "curve": public_key.curve.name,
        }

    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return {"algorithm": "Ed25519", "key_size": None}

    if isinstance(public_key, ed448.Ed448PublicKey):
        return {"algorithm": "Ed448", "key_size": None}

    return {
        "algorithm": type(public_key).__name__,
        "key_size": None,
    }


def _get_extension(certificate, extension_oid):
    """Return an X.509 extension, or None if it is absent."""

    try:
        return certificate.extensions.get_extension_for_oid(
            extension_oid
        ).value
    except x509.ExtensionNotFound:
        return None


def analyze_certificate(certificate_data):
    """
    Parse and analyze one DER or PEM X.509 certificate.

    This function analyzes certificate metadata only.
    It does not establish certificate-chain trust.
    """

    if not certificate_data:
        return {
            "success": False,
            "status": "not_available",
            "message": "No certificate data was supplied.",
        }

    if isinstance(certificate_data, str):
        certificate_data = certificate_data.encode("utf-8")

    try:
        if b"-----BEGIN CERTIFICATE-----" in certificate_data:
            certificate = x509.load_pem_x509_certificate(
                certificate_data
            )
        else:
            certificate = x509.load_der_x509_certificate(
                certificate_data
            )

        now = datetime.now(timezone.utc)

        not_before = certificate.not_valid_before_utc
        not_after = certificate.not_valid_after_utc

        public_key = certificate.public_key()
        public_key_details = _get_public_key_details(public_key)

        san_extension = _get_extension(
            certificate,
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
        )

        dns_names = []
        ip_addresses = []

        if san_extension:
            dns_names = san_extension.get_values_for_type(
                x509.DNSName
            )

            ip_addresses = [
                str(address)
                for address in san_extension.get_values_for_type(
                    x509.IPAddress
                )
            ]

        basic_constraints = _get_extension(
            certificate,
            ExtensionOID.BASIC_CONSTRAINTS,
        )

        key_usage = _get_extension(
            certificate,
            ExtensionOID.KEY_USAGE,
        )

        warnings = []

        if now < not_before:
            warnings.append("Certificate is not yet valid.")

        if now > not_after:
            warnings.append("Certificate has expired.")

        if (
            certificate.signature_hash_algorithm is not None
            and certificate.signature_hash_algorithm.name.lower()
            in {"md5", "sha1"}
        ):
            warnings.append(
                "Certificate uses a weak signature hash algorithm."
            )

        if (
            public_key_details["algorithm"] == "RSA"
            and public_key_details["key_size"] < 2048
        ):
            warnings.append(
                "RSA public key is smaller than 2048 bits."
            )

        return {
            "success": True,
            "status": "analyzed",
            "subject": certificate.subject.rfc4514_string(),
            "issuer": certificate.issuer.rfc4514_string(),
            "serial_number": format(
                certificate.serial_number, "x"
            ),
            "version": certificate.version.name,
            "validity": {
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
                "is_expired": now > not_after,
                "is_not_yet_valid": now < not_before,
            },
            "subject_alternative_names": {
                "dns_names": dns_names,
                "ip_addresses": ip_addresses,
            },
            "signature": {
                "algorithm": certificate.signature_algorithm_oid.dotted_string,
                "hash_algorithm": (
                    certificate.signature_hash_algorithm.name
                    if certificate.signature_hash_algorithm
                    else None
                ),
            },
            "public_key": public_key_details,
            "basic_constraints": (
                {
                    "is_ca": basic_constraints.ca,
                    "path_length": basic_constraints.path_length,
                }
                if basic_constraints
                else None
            ),
            "key_usage": (
                {
                    "digital_signature": key_usage.digital_signature,
                    "key_encipherment": key_usage.key_encipherment,
                    "key_agreement": key_usage.key_agreement,
                    "key_cert_sign": key_usage.key_cert_sign,
                    "crl_sign": key_usage.crl_sign,
                }
                if key_usage
                else None
            ),
            "warnings": warnings,
        }

    except (
        ValueError,
        TypeError,
        UnsupportedAlgorithm,
    ) as error:
        return {
            "success": False,
            "status": "parse_error",
            "message": str(error),
        }


def analyze_capture_certificates(capture_file, packets=None, tls_connections=None):
    """
    Extract visible TLS certificates, analyze X.509 metadata,
    correlate certificates with TLS connections, and verify PKI trust.

    Certificate metadata and trust verification are kept separate.
    """

    from analyzer.packet_parser import extract_certificates
    from analyzer.pki_validator import (
        verify_server_certificate,
        get_revocation_endpoints,
    )

    extraction = extract_certificates(capture_file)

    if not extraction["success"]:
        return {
            "success": False,
            "message": extraction["message"],
            "total_certificates": 0,
            "analyzed_certificates": []
        }

    certificates = extraction["certificates"]
    analyzed_certificates = []

    # Group certificates by the frame in which they were observed.
    certificates_by_frame = {}

    for certificate in certificates:
        frame = str(certificate.get("frame_number"))
        certificates_by_frame.setdefault(frame, []).append(certificate)

    # Index packets by frame number.
    packets_by_frame = {}

    for packet in packets or []:
        frame = str(packet.get("frame.number"))

        if frame and frame != "None":
            packets_by_frame.setdefault(frame, []).append(packet)

    # Index TLS connections by their connection identifiers.
    tls_connection_lookup = {
        connection.get("connection_id"): connection
        for connection in (tls_connections or [])
    }

    for frame_certificates in certificates_by_frame.values():

        frame_certificates.sort(
            key=lambda item: item.get("certificate_index", 0)
        )

        frame_number = str(
            frame_certificates[0].get("frame_number")
        )

        frame_packets = packets_by_frame.get(frame_number, [])

        matching_connections = {}

        for packet in frame_packets:
            tcp_stream = packet.get("tcp.stream")

            if tcp_stream is None or tcp_stream == "":
                continue

            connection_id = str(("TCP", str(tcp_stream)))
            connection = tls_connection_lookup.get(connection_id)

            if connection is not None:
                matching_connections[connection_id] = connection

        connection = None
        server = None
        expected_identity = None
        identity_source = None
        identity_status = "not_available"
        pki_result = {
            "success": False,
            "status": "not_available",
            "trusted": False,
            "message": "Insufficient evidence to identify the TLS server."
        }

        # A certificate must map to exactly one TLS connection.
        if len(matching_connections) == 1:

            connection_id, connection = next(
                iter(matching_connections.items())
            )

            roles = connection.get("handshake_roles", {})
            server = roles.get("server")

            # Do not verify certificates on ambiguous connections.
            if (
                roles.get("status") != "ambiguous"
                and server
                and len(frame_packets) > 0
            ):

                server_endpoint = (
                    str(server.get("ip")),
                    str(server.get("port"))
                )

                certificate_server_direction = any(
                    (
                        str(packet.get("ip.src")),
                        str(packet.get("tcp.srcport"))
                    ) == server_endpoint
                    for packet in frame_packets
                )

                if certificate_server_direction:
                    # Collect TCP stream IDs from the certificate frame.
                    stream_ids = {
                        str(packet.get("tcp.stream"))
                        for packet in frame_packets
                        if packet.get("tcp.stream") is not None
                    }

                    # Collect SNI values from the same TLS connection.
                    sni_values = set()

                    for packet in packets or []:
                        if str(packet.get("tcp.stream")) not in stream_ids:
                            continue

                        sni = packet.get(
                            "tls.handshake.extensions_server_name"
                        )

                        if sni:
                            for value in str(sni).split(","):
                                value = value.strip()

                                if value:
                                    sni_values.add(value)

                    if len(sni_values) == 1:
                        expected_identity = next(iter(sni_values))
                        identity_source = "tls_sni"
                        identity_status = "identified"

                    elif len(sni_values) == 0:
                        expected_identity = server.get("ip")
                        identity_source = "observed_server_ip"
                        identity_status = (
                            "identified"
                            if expected_identity
                            else "not_available"
                        )

                    else:
                        identity_status = "ambiguous"

                    if expected_identity and identity_status == "identified":

                        # TLS Certificate messages normally list the leaf
                        # first, followed by intermediate certificates.
                        leaf = frame_certificates[0]

                        intermediate_certificates = []

                        for intermediate in frame_certificates[1:]:
                            try:
                                intermediate_certificates.append(
                                    bytes.fromhex(
                                        intermediate["der_hex"]
                                    )
                                )
                            except (ValueError, TypeError):
                                continue

                        try:
                            leaf_bytes = bytes.fromhex(
                                leaf["der_hex"]
                            )

                            pki_result = verify_server_certificate(
                                certificate_data=leaf_bytes,
                                hostname=expected_identity,
                                intermediate_certificates=(
                                    intermediate_certificates
                                ),
                            )
                            revocation_endpoints = get_revocation_endpoints(
                                leaf_bytes
                            )

                            pki_result["revocation"] = {
                                "status": "not_checked",
                                "crl_urls": revocation_endpoints["crl_urls"],
                                "ocsp_urls": revocation_endpoints["ocsp_urls"],
                                "message": (
                                    "Revocation endpoints extracted. "
                                    "No CRL or OCSP evidence was supplied "
                                    "for verification."
                                ),
                            }
                                
                              
                            

                        except Exception as error:
                            pki_result = {
                                "success": False,
                                "status": "verification_error",
                                "trusted": False,
                                "message": str(error)
                            }

                else:
                    pki_result["message"] = (
                        "Certificate frame direction does not match "
                        "the identified TLS server."
                    )

        elif len(matching_connections) > 1:
            identity_status = "ambiguous"
            pki_result["message"] = (
                "Certificate frame maps to multiple TLS connections."
            )

        # Analyze every certificate independently for X.509 metadata.
        for index, certificate in enumerate(frame_certificates):

            try:
                certificate_bytes = bytes.fromhex(
                    certificate["der_hex"]
                )

                analysis = analyze_certificate(certificate_bytes)

            except Exception as error:
                analysis = {
                    "success": False,
                    "status": "error",
                    "message": str(error)
                }

            is_leaf = index == 0

            if is_leaf:
                certificate_pki = dict(pki_result)
            else:
                certificate_pki = {
                    "success": False,
                    "status": "intermediate",
                    "trusted": False,
                    "message": (
                        "Intermediate certificate. Its trust is assessed "
                        "as part of the leaf certificate chain."
                    )
                }

            analyzed_certificates.append({
                "frame_number": certificate["frame_number"],
                "certificate_index": certificate["certificate_index"],
                "size_bytes": certificate["size_bytes"],
                "analysis": analysis,
                "tls_connection_id": (
                    connection.get("connection_id")
                    if connection else None
                ),
                "expected_identity": (
                    expected_identity if is_leaf else None
                ),
                "identity_source": (
                    identity_source if is_leaf else None
                ),
                "identity_status": (
                    identity_status if is_leaf else "not_applicable"
                ),
                "pki_verification": certificate_pki
            })

    return {
        "success": True,
        "message": "Certificate metadata and PKI analysis completed.",
        "total_certificates": len(certificates),
        "analyzed_certificates": analyzed_certificates
    }
