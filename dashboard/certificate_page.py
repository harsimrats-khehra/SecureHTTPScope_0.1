import streamlit as st

from dashboard.common import table


def render(report):
    st.header("Certificates")
    certificates = report["certificate_analysis"]

    if certificates.get("success") is False:
        st.warning(f"Certificate analysis unavailable: {certificates.get('message')}")
        return

    rows = []

    for item in certificates.get("analyzed_certificates", []):
        details = item.get("analysis") or {}
        validity = details.get("validity") or {}
        pki = item.get("pki_verification") or {}
        rows.append({
            "subject": details.get("subject"),
            "issuer": details.get("issuer"),
            "expected_identity": item.get("expected_identity"),
            "not_before": validity.get("not_before"),
            "not_after": validity.get("not_after"),
            "key": f"{(details.get('public_key') or {}).get('algorithm')} "
                   f"{(details.get('public_key') or {}).get('key_size')}",
            "chain_validation": pki.get("status", "not_checked"),
            "revocation": (pki.get("revocation") or {}).get("status", "not_checked"),
        })

    table(
        rows,
        "No certificates were visible. TLS 1.3 encrypts certificates, so this "
        "does not mean the connections are insecure.",
    )
    st.caption(
        "Revocation is reported as not_checked unless CRL or OCSP evidence was "
        "supplied and verified. Extracted endpoints are not a revocation result. "
        "The same certificate can appear once per connection."
    )

    for item in certificates.get("analyzed_certificates", []):
        message = (item.get("pki_verification") or {}).get("message")
        if message and item.get("identity_status") != "not_applicable":
            with st.expander(f"Validation detail: frame {item.get('frame_number')}"):
                st.write(message)
