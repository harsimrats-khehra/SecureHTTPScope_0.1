"""
Analyze normalized flow metadata submitted by the Android app.

The Android VPN service sees raw TCP byte streams, so it can report TLS
hello fields and (for TLS 1.2 and earlier) plaintext certificates. It cannot
see encrypted handshake fields, HTTP headers or payloads, and it does not
measure TCP retransmissions. This module keeps those gaps explicit instead of
guessing, and reuses the same rule engine, PKI validator, ML engine and report
generator as the PCAP pipeline.

Schema version 1 (JSON object):
  flows[]: flow_id, protocol (TCP|UDP), dst_ip, dst_port, first_seen,
           last_seen, packets_out, packets_in, bytes_out, bytes_in,
           tcp_resets, tls{client_hello, server_hello, certificates_der_b64,
           alerts}
  dns[]:   name, answers[]
Version strings use the same hex form as TShark, e.g. "0x0304".
"""
import base64
import binascii
import ipaddress
import re
from collections import defaultdict

from analyzer.certificate_analyzer import analyze_certificate
from analyzer.ml_engine import FEATURES, analyze as analyze_ml
from analyzer.pki_validator import verify_server_certificate
from analyzer.security_rules import analyze_connections

SCHEMA_VERSION = 1
MAX_FLOWS = 5000
MAX_DNS = 5000
MAX_CERTS_PER_FLOW = 10
MAX_CERT_BYTES = 16384
MAX_LIST = 512
HEX16 = re.compile(r"^0x[0-9a-fA-F]{4}$")
HOSTNAME = re.compile(r"^[A-Za-z0-9._-]{1,253}$")

# Features the Android collector cannot measure. They are sent to the ML
# engine as 0, which makes them constant (no influence) within one session.
UNAVAILABLE_ML_FEATURES = [
    "tls_packets", "dns_packets", "tcp_retransmissions",
]


class MetadataError(ValueError):
    """Raised when submitted metadata is malformed."""


def _number(value, name, minimum=0.0):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MetadataError(f"{name} must be a number.")
    if value < minimum or value != value:
        raise MetadataError(f"{name} is out of range.")
    return float(value)


def _hex_list(values, name):
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > MAX_LIST:
        raise MetadataError(f"{name} must be a short list.")
    cleaned = []
    for item in values:
        if not isinstance(item, str) or not HEX16.match(item):
            raise MetadataError(f"{name} contains an invalid value.")
        cleaned.append(item.lower())
    return cleaned


def _ip(value, name):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        raise MetadataError(f"{name} is not a valid IP address.")


def _hostname(value, name):
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not HOSTNAME.match(value):
        raise MetadataError(f"{name} is not a valid host name.")
    return value.lower().rstrip(".")


def _validate_flow(raw, index):
    if not isinstance(raw, dict):
        raise MetadataError(f"flows[{index}] must be an object.")

    protocol = str(raw.get("protocol", "")).upper()
    if protocol not in ("TCP", "UDP"):
        raise MetadataError(f"flows[{index}].protocol must be TCP or UDP.")

    flow_id = raw.get("flow_id")
    if not isinstance(flow_id, str) or not 0 < len(flow_id) <= 64:
        raise MetadataError(f"flows[{index}].flow_id is required.")

    port = raw.get("dst_port")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise MetadataError(f"flows[{index}].dst_port is invalid.")

    first = _number(raw.get("first_seen", 0), "first_seen")
    last = _number(raw.get("last_seen", first), "last_seen")

    tls = raw.get("tls")
    if tls is not None and not isinstance(tls, dict):
        raise MetadataError(f"flows[{index}].tls must be an object.")
    tls = tls or {}

    hello = tls.get("client_hello")
    server = tls.get("server_hello")
    certs = []

    for encoded in tls.get("certificates_der_b64") or []:
        if len(certs) >= MAX_CERTS_PER_FLOW:
            break
        try:
            data = base64.b64decode(encoded, validate=True)
        except (binascii.Error, TypeError, ValueError):
            raise MetadataError(f"flows[{index}] has an invalid certificate.")
        if not 0 < len(data) <= MAX_CERT_BYTES:
            raise MetadataError(f"flows[{index}] has an oversized certificate.")
        certs.append(data)

    return {
        "flow_id": flow_id,
        "protocol": protocol,
        "dst_ip": _ip(raw.get("dst_ip"), f"flows[{index}].dst_ip"),
        "dst_port": port,
        "first_seen": first,
        "last_seen": max(first, last),
        "packets": int(_number(raw.get("packets_out", 0), "packets_out")
                       + _number(raw.get("packets_in", 0), "packets_in")),
        "bytes": int(_number(raw.get("bytes_out", 0), "bytes_out")
                     + _number(raw.get("bytes_in", 0), "bytes_in")),
        "resets": int(_number(raw.get("tcp_resets", 0), "tcp_resets")),
        "client_hello": None if not hello else {
            "sni": _hostname(hello.get("sni"), "sni"),
            "versions": _hex_list(hello.get("offered_versions"), "offered_versions"),
            "ciphers": _hex_list(hello.get("offered_ciphers"), "offered_ciphers"),
        },
        "server_hello": None if not server else {
            "selected": _hex_list(
                [server["selected_version"]] if server.get("selected_version") else [],
                "selected_version",
            ),
            "legacy": _hex_list(
                [server["legacy_version"]] if server.get("legacy_version") else [],
                "legacy_version",
            ),
            "cipher": _hex_list(
                [server["cipher"]] if server.get("cipher") else [], "cipher"
            ),
            "extension": bool(server.get("selected_version")),
        },
        "certificates": certs,
        "alerts": [
            item for item in (tls.get("alerts") or [])[:MAX_LIST]
            if isinstance(item, dict)
        ],
    }


def validate_metadata(payload):
    """Validate a submitted metadata document and return clean flows/DNS."""
    if not isinstance(payload, dict):
        raise MetadataError("Metadata must be a JSON object.")

    if payload.get("schema_version") != SCHEMA_VERSION:
        raise MetadataError(f"Unsupported schema_version; expected {SCHEMA_VERSION}.")

    flows = payload.get("flows")
    if not isinstance(flows, list) or len(flows) > MAX_FLOWS:
        raise MetadataError(f"flows must be a list of at most {MAX_FLOWS} items.")

    dns = payload.get("dns") or []
    if not isinstance(dns, list) or len(dns) > MAX_DNS:
        raise MetadataError(f"dns must be a list of at most {MAX_DNS} items.")

    clean_dns = []
    for index, item in enumerate(dns):
        if not isinstance(item, dict):
            raise MetadataError(f"dns[{index}] must be an object.")
        name = _hostname(item.get("name"), f"dns[{index}].name")
        answers = [
            _ip(answer, f"dns[{index}].answers")
            for answer in (item.get("answers") or [])[:MAX_LIST]
        ]
        if name:
            clean_dns.append({"name": name, "answers": answers})

    clean_flows = [_validate_flow(item, i) for i, item in enumerate(flows)]
    ids = [flow["flow_id"] for flow in clean_flows]
    if len(ids) != len(set(ids)):
        raise MetadataError("flow_id values must be unique.")

    return clean_flows, clean_dns


def _connection_features(flow):
    hello = flow["client_hello"]
    server = flow["server_hello"]
    duration = round(flow["last_seen"] - flow["first_seen"], 6)

    return {
        "connection_id": flow["flow_id"],
        "transport_protocol": flow["protocol"],
        "destination_ip": flow["dst_ip"],
        "destination_port": flow["dst_port"],
        "total_packets": flow["packets"],
        "total_bytes": flow["bytes"],
        "duration_seconds": duration,
        "client_hello_count": 1 if hello else 0,
        "server_hello_count": 1 if server else 0,
        "client_offered_versions": hello["versions"] if hello else [],
        "server_selected_versions": server["selected"] if server else [],
        "server_legacy_versions": server["legacy"] if server else [],
        "server_supported_version_extension_observed": (
            server["extension"] if server else False
        ),
        "client_offered_ciphers": hello["ciphers"] if hello else [],
        "server_selected_ciphers": server["cipher"] if server else [],
        "server_names": [hello["sni"]] if hello and hello["sni"] else [],
        "tls_alert_count": len(flow["alerts"]),
        "tcp_reset_count": flow["resets"],
        # UDP/443 is probably QUIC, which this collector cannot inspect.
        "quic_detected": flow["protocol"] == "UDP" and flow["dst_port"] == 443,
    }


def _identify(flows, dns):
    ip_to_names = defaultdict(set)
    for item in dns:
        for address in item["answers"]:
            ip_to_names[address].add(item["name"])

    rows = []
    for flow in flows:
        hello = flow["client_hello"]
        names = ip_to_names.get(flow["dst_ip"], set())

        if hello and hello["sni"]:
            hostname, confidence, evidence = hello["sni"], "identified", "TLS SNI"
        elif len(names) == 1:
            hostname, confidence, evidence = next(iter(names)), "probable", "DNS answer"
        else:
            hostname, confidence = None, "unknown"
            evidence = "Ambiguous DNS answers" if names else "No SNI or DNS evidence"

        rows.append({
            "connection_id": flow["flow_id"],
            "hostname": hostname,
            "confidence": confidence,
            "evidence": evidence,
            "destination_ip": flow["dst_ip"],
            "transport_protocol": flow["protocol"],
        })

    return {"success": True, "connections": rows}


def _certificates(flows, hostnames):
    analyzed = []

    for flow in flows:
        if not flow["certificates"]:
            continue

        leaf, *chain = flow["certificates"]
        hostname = hostnames.get(flow["flow_id"])
        details = analyze_certificate(leaf)

        if hostname:
            verification = verify_server_certificate(
                leaf, hostname, intermediate_certificates=chain
            )
        else:
            verification = {
                "status": "not_checked",
                "message": "No host name was observed, so identity was not checked.",
            }

        verification = dict(verification)
        verification["revocation"] = {
            "status": "not_checked",
            "message": "Revocation is not checked during passive analysis.",
        }
        analyzed.append({
            "tls_connection_id": flow["flow_id"],
            "expected_identity": hostname,
            "analysis": details,
            "pki_verification": verification,
        })

    return {
        "success": True,
        "total_certificates": len(analyzed),
        "analyzed_certificates": analyzed,
        "message": (
            "Certificates are visible only for TLS 1.2 and earlier; "
            "TLS 1.3 encrypts them."
        ),
    }


def _ml_flows(flows):
    rows = []
    for flow in flows:
        duration = flow["last_seen"] - flow["first_seen"]
        packets, size = flow["packets"], flow["bytes"]
        rows.append({
            "flow": flow["flow_id"],
            "packets": packets,
            "bytes": size,
            "duration_seconds": duration,
            "avg_packet_size": size / packets if packets else 0.0,
            "packets_per_second": packets / duration if duration > 0 else 0.0,
            "bytes_per_second": size / duration if duration > 0 else 0.0,
            "tls_packets": 0.0,
            "dns_packets": 0.0,
            "tcp_retransmissions": 0.0,
            "tcp_resets": flow["resets"],
            "tls_alert_count": len(flow["alerts"]),
        })
    return rows


def analyze_metadata(payload, session_name="Android session"):
    """Run the shared analysis engine over submitted Android metadata."""
    flows, dns = validate_metadata(payload)
    connections = [_connection_features(flow) for flow in flows]
    websites = _identify(flows, dns)
    hostnames = {
        row["connection_id"]: row["hostname"] for row in websites["connections"]
    }
    findings = analyze_connections(connections)
    tls_connections = [
        item for item in connections
        if item["client_hello_count"] or item["server_hello_count"]
    ]

    ml_flows = _ml_flows(flows)
    ml_errors = []
    try:
        ml = analyze_ml(ml_flows) if ml_flows else {
            "status": "not_run", "message": "No flows were submitted.",
            "flow_count": 0, "anomaly_count": 0, "anomalies": [],
        }
        ml = dict(ml)
        ml["unavailable_features"] = UNAVAILABLE_ML_FEATURES
    except Exception as error:
        ml = {"status": "unavailable", "message": str(error),
              "flow_count": len(ml_flows), "anomaly_count": 0, "anomalies": []}
        ml_errors.append(str(error))

    return {
        "success": True,
        "message": "Android metadata analysis completed.",
        "capture": {
            "file_name": session_name,
            "file_format": "Android metadata (schema v1)",
            "source": "android",
        },
        "packet_count": sum(flow["packets"] for flow in flows),
        "connection_count": len(connections),
        "connections": connections,
        "dns": {
            "hostname_to_ips": {
                item["name"]: item["answers"] for item in dns
            },
            "dns_transactions": [],
        },
        "website_identification": websites,
        "certificates": _certificates(flows, hostnames),
        "tls_analysis": {
            "success": True,
            "total_connections": len(tls_connections),
            "connections": [],
        },
        "findings": findings,
        "aggregation": {},
        "windows": [],
        "ml_flows": ml_flows,
        "ml": ml,
        "ml_status": ml.get("status", "unavailable"),
        "ml_errors": ml_errors,
        "flow_times": {
            flow["flow_id"]: flow["last_seen"] for flow in flows
        },
        "session": {
            "started": min((f["first_seen"] for f in flows), default=0.0),
            "ended": max((f["last_seen"] for f in flows), default=0.0),
        },
    }
