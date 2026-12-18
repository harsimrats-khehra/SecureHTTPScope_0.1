"""Derived views of a report that the dashboard and history store share."""

VERSION_NAMES = {
    "0x0300": "SSL 3.0", "0x0301": "TLS 1.0", "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2", "0x0304": "TLS 1.3",
}
SEVERITY_ORDER = ["High", "Medium", "Informational"]


def selected_versions(connection):
    """TLS versions the server selected, or [] when no ServerHello was seen."""
    if not connection.get("server_hello_count"):
        return []

    versions = (
        connection.get("server_selected_versions")
        or connection.get("server_legacy_versions")
        or []
    )
    return [VERSION_NAMES.get(item.lower(), item) for item in versions]


def tls_rows(report):
    """One row per connection that showed TLS handshake activity."""
    status_by_id = {
        item.get("connection_id"): item.get("handshake_status") or {}
        for item in report.get("tls_analysis", {}).get("connections", [])
    }
    rows = []

    for item in report.get("connections", []):
        if not (item.get("client_hello_count") or item.get("server_hello_count")):
            continue

        status = status_by_id.get(item["connection_id"], {})
        versions = selected_versions(item)
        rows.append({
            "connection": item["connection_id"],
            "server_name": ", ".join(item.get("server_names") or []) or "Not observed",
            "selected_version": ", ".join(versions) or "Not observed",
            "selected_cipher": ", ".join(item.get("server_selected_ciphers") or [])
                               or "Not observed",
            "client_hello": bool(item.get("client_hello_count")),
            "server_hello": bool(item.get("server_hello_count")),
            "quic": bool(item.get("quic_detected")),
            "handshake": status.get("status", "unknown"),
        })

    return rows


def website_profiles(report):
    """Group connections by hostname; unnamed ones stay 'Unidentified'."""
    connections = {
        item["connection_id"]: item for item in report.get("connections", [])
    }
    findings = report.get("security_assessment", {}).get("findings", [])
    anomalies = report.get("ml_analysis", {}).get("anomalies", [])
    profiles = {}

    for item in report.get("website_identification", {}).get("connections", []):
        name = item.get("hostname") or "Unidentified"
        profile = profiles.setdefault(name, {
            "hostname": name,
            "confidence": set(),
            "destination_ips": set(),
            "connection_ids": [],
            "tls_versions": set(),
        })
        profile["confidence"].add(item.get("confidence"))
        if item.get("destination_ip"):
            profile["destination_ips"].add(item["destination_ip"])
        profile["connection_ids"].append(item["connection_id"])
        profile["tls_versions"].update(
            selected_versions(connections.get(item["connection_id"], {}))
        )

    for profile in profiles.values():
        ids = set(profile["connection_ids"])
        profile["findings"] = [f for f in findings if f.get("connection_id") in ids]
        profile["anomalies"] = [a for a in anomalies if a.get("flow") in ids]
        for key in ("confidence", "destination_ips", "tls_versions"):
            profile[key] = sorted(x for x in profile[key] if x)

    return sorted(profiles.values(), key=lambda p: p["hostname"])
