
from datetime import datetime, timezone
from ipaddress import ip_address

from cryptography.x509 import ocsp

from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    ec,
    dsa,
    ed25519,
    ed448,
    padding,
)

from cryptography.x509.oid import AuthorityInformationAccessOID

import certifi
import warnings

from cryptography.utils import CryptographyDeprecationWarning

from cryptography import x509
from cryptography.x509 import verification
from cryptography.x509.verification import VerificationError


def _load_trusted_certificates(trusted_ca_certificates=None):
    """Load trusted root certificates from a custom list or certifi."""

    if trusted_ca_certificates is not None:
        return [
            _load_certificate(cert)
            for cert in trusted_ca_certificates
        ]

    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=r"Parsed a serial number which wasn't positive.*",
            category=CryptographyDeprecationWarning,
        )

        with open(certifi.where(), "rb") as ca_file:
            return x509.load_pem_x509_certificates(
                ca_file.read()
            )


def _load_certificate(certificate_data):
    """Load one PEM or DER X.509 certificate."""

    if isinstance(certificate_data, str):
        certificate_data = certificate_data.encode("utf-8")

    if b"-----BEGIN CERTIFICATE-----" in certificate_data:
        return x509.load_pem_x509_certificate(certificate_data)

    return x509.load_der_x509_certificate(certificate_data)


def _load_intermediates(intermediate_certificates):
    """Load supplied intermediate certificates."""

    certificates = []

    for certificate_data in intermediate_certificates or []:
        certificates.append(_load_certificate(certificate_data))

    return certificates


def verify_server_certificate(
    certificate_data,
    hostname,
    intermediate_certificates=None,
    max_chain_depth=8,
    trusted_ca_certificates=None,
):
    """
    Verify a server certificate against the certifi CA trust store.

    This checks certificate-chain signatures, validity and server
    identity according to the cryptography verification policy.

    It does not perform a live network connection.
    """

    if not certificate_data:
        return {
            "success": False,
            "status": "not_available",
            "trusted": False,
            "message": "No server certificate was supplied.",
        }

    if not hostname or not isinstance(hostname, str):
        return {
            "success": False,
            "status": "invalid_hostname",
            "trusted": False,
            "message": "A valid hostname or IP address is required.",
        }

    if max_chain_depth < 0:
        return {
            "success": False,
            "status": "invalid_configuration",
            "trusted": False,
            "message": "Maximum chain depth cannot be negative.",
        }

    try:
        leaf = _load_certificate(certificate_data)

        intermediates = _load_intermediates(
            intermediate_certificates
        )

        trusted_certificates = _load_trusted_certificates(
            trusted_ca_certificates
)

        store = verification.Store(trusted_certificates)

        builder = (
            verification.PolicyBuilder()
            .store(store)
            .time(datetime.now(timezone.utc))
            .max_chain_depth(max_chain_depth)
        )

        try:
            expected_ip = ip_address(hostname)
        except ValueError:
            subject = x509.DNSName(hostname)
        else:
            subject = x509.IPAddress(expected_ip)

        verifier = builder.build_server_verifier(subject)

        verified_chain = verifier.verify(
            leaf,
            intermediates,
        )

        return {
            "success": True,
            "status": "trusted",
            "trusted": True,
            "hostname": hostname,
            "chain_length": len(verified_chain),
            "message": "Certificate chain and server identity verified.",
        }

    except VerificationError as error:
        return {
            "success": True,
            "status": "untrusted",
            "trusted": False,
            "hostname": hostname,
            "message": str(error),
        }

    except (
        ValueError,
        TypeError,
        OSError,
    ) as error:
        return {
            "success": False,
            "status": "verification_error",
            "trusted": False,
            "message": str(error),
        }

def get_revocation_endpoints(certificate_data):
    """Extract CRL distribution points and OCSP responder URLs."""

    certificate = _load_certificate(certificate_data)

    crl_urls = []
    ocsp_urls = []

    try:
        crl_points = certificate.extensions.get_extension_for_class(
            x509.CRLDistributionPoints
        ).value

        for point in crl_points:
            if point.full_name:
                for name in point.full_name:
                    if isinstance(name, x509.UniformResourceIdentifier):
                        crl_urls.append(name.value)

    except x509.ExtensionNotFound:
        pass

    try:
        aia = certificate.extensions.get_extension_for_class(
            x509.AuthorityInformationAccess
        ).value

        for description in aia:
            if (
                description.access_method
                == AuthorityInformationAccessOID.OCSP
                and isinstance(
                    description.access_location,
                    x509.UniformResourceIdentifier,
                )
            ):
                ocsp_urls.append(description.access_location.value)

    except x509.ExtensionNotFound:
        pass

    return {
        "crl_urls": list(dict.fromkeys(crl_urls)),
        "ocsp_urls": list(dict.fromkeys(ocsp_urls)),
    }
def check_crl_status(certificate_data, issuer_certificate_data, crl_data):
    """Check a certificate's revocation status using a supplied CRL."""

    try:
        certificate = _load_certificate(certificate_data)
        issuer = _load_certificate(issuer_certificate_data)

        if isinstance(crl_data, str):
            crl_data = crl_data.encode("utf-8")

        if b"-----BEGIN X509 CRL-----" in crl_data:
            crl = x509.load_pem_x509_crl(crl_data)
        else:
            crl = x509.load_der_x509_crl(crl_data)

        if crl.issuer != issuer.subject:
            return {
                "status": "unknown",
                "message": "CRL issuer does not match certificate issuer.",
            }

        now = datetime.now(timezone.utc)

        if crl.next_update_utc is None or crl.next_update_utc < now:
            return {
                "status": "unavailable",
                "message": "CRL is expired or has no next update time.",
            }

        public_key = issuer.public_key()
        signature_hash = crl.signature_hash_algorithm

        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                padding.PKCS1v15(),
                signature_hash,
            )

        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                ec.ECDSA(signature_hash),
            )

        elif isinstance(public_key, dsa.DSAPublicKey):
            public_key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                signature_hash,
            )

        elif isinstance(
            public_key,
            (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey),
        ):
            public_key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
            )

        else:
            return {
                "status": "unknown",
                "message": "Unsupported CRL signature algorithm.",
            }

        revoked = crl.get_revoked_certificate_by_serial_number(
            certificate.serial_number
        )

        if revoked is not None:
            return {
                "status": "revoked",
                "message": "Certificate is listed in the CRL.",
            }

        return {
            "status": "good",
            "message": "Certificate is not listed in the verified CRL.",
        }

    except Exception as error:
        return {
            "status": "unknown",
            "message": f"CRL verification failed: {error}",
        }
def check_ocsp_status(
    certificate_data,
    issuer_certificate_data,
    response_data,
):
    """Verify an issuer-signed OCSP response."""

    try:
        certificate = _load_certificate(certificate_data)
        issuer = _load_certificate(issuer_certificate_data)

        if isinstance(response_data, str):
            response_data = response_data.encode("utf-8")

        response = ocsp.load_der_ocsp_response(response_data)

        if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            return {
                "status": "unavailable",
                "message": "OCSP responder returned an unsuccessful response.",
            }

        if response.serial_number != certificate.serial_number:
            return {
                "status": "unknown",
                "message": "OCSP response is for a different certificate.",
            }

        if response.responder_name != issuer.subject:
            return {
                "status": "unknown",
                "message": "OCSP response was not identified as issuer-signed.",
            }

        now = datetime.now(timezone.utc)

        if response.this_update_utc > now:
            return {
                "status": "unknown",
                "message": "OCSP response is not yet valid.",
            }

        if (
            response.next_update_utc is None
            or response.next_update_utc < now
        ):
            return {
                "status": "unavailable",
                "message": "OCSP response is expired or has no next update.",
            }

        public_key = issuer.public_key()
        algorithm = response.signature_hash_algorithm

        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                response.signature,
                response.tbs_response_bytes,
                padding.PKCS1v15(),
                algorithm,
            )

        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(
                response.signature,
                response.tbs_response_bytes,
                ec.ECDSA(algorithm),
            )

        elif isinstance(public_key, dsa.DSAPublicKey):
            public_key.verify(
                response.signature,
                response.tbs_response_bytes,
                algorithm,
            )

        elif isinstance(
            public_key,
            (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey),
        ):
            public_key.verify(
                response.signature,
                response.tbs_response_bytes,
            )

        else:
            return {
                "status": "unknown",
                "message": "Unsupported OCSP signature algorithm.",
            }

        if response.certificate_status == ocsp.OCSPCertStatus.REVOKED:
            return {
                "status": "revoked",
                "message": "OCSP responder reports this certificate as revoked.",
            }

        if response.certificate_status == ocsp.OCSPCertStatus.GOOD:
            return {
                "status": "good",
                "message": "Valid issuer-signed OCSP response reports good status.",
            }

        return {
            "status": "unknown",
            "message": "OCSP responder reports unknown certificate status.",
        }

    except Exception as error:
        return {
            "status": "unknown",
            "message": f"OCSP verification failed: {error}",
        }