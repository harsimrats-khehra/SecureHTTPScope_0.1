
from collections import defaultdict


# TLS handshake message types
HANDSHAKE_TYPES = {
    "1": "ClientHello",
    "2": "ServerHello",
    "4": "NewSessionTicket",
    "8": "EncryptedExtensions",
    "11": "Certificate",
    "12": "ServerKeyExchange",
    "13": "CertificateRequest",
    "14": "ServerHelloDone",
    "15": "CertificateVerify",
    "16": "ClientKeyExchange",
    "20": "Finished",
}


# Common TLS extension types
EXTENSION_TYPES = {
    "0": "server_name",
    "5": "status_request",
    "10": "supported_groups",
    "11": "ec_point_formats",
    "13": "signature_algorithms",
    "16": "application_layer_protocol_negotiation",
    "23": "extended_master_secret",
    "35": "session_ticket",
    "43": "supported_versions",
    "45": "psk_key_exchange_modes",
    "51": "key_share",
    "65281": "renegotiation_info",
}


# Common TLS named groups
SUPPORTED_GROUPS = {
    "0x0017": "secp256r1",
    "0x0018": "secp384r1",
    "0x0019": "secp521r1",
    "0x001d": "x25519",
    "0x001e": "x448",
    "0x0100": "ffdhe2048",
    "0x0101": "ffdhe3072",
    "0x0102": "ffdhe4096",
}


# TLS Signature Scheme identifiers
SIGNATURE_SCHEMES = {
    "0x0201": "rsa_pkcs1_sha1",
    "0x0202": "dsa_sha1",
    "0x0203": "ecdsa_sha1",
    "0x0401": "rsa_pkcs1_sha256",
    "0x0403": "ecdsa_secp256r1_sha256",
    "0x0501": "rsa_pkcs1_sha384",
    "0x0503": "ecdsa_secp384r1_sha384",
    "0x0601": "rsa_pkcs1_sha512",
    "0x0603": "ecdsa_secp521r1_sha512",
    "0x0804": "rsa_pss_rsae_sha256",
    "0x0805": "rsa_pss_rsae_sha384",
    "0x0806": "rsa_pss_rsae_sha512",
}


def _split_values(value):
    """Convert comma-separated TShark values into a clean list."""

    if value is None:
        return []

    return [
        item.strip()
        for item in str(value).split(",")
        if item.strip()
    ]


def _get_handshake_types(packets):
    """Collect unique handshake message types."""

    observed = set()

    for packet in packets:
        observed.update(
            _split_values(packet.get("tls.handshake.type"))
        )

    return sorted(
        observed,
        key=lambda value: int(value) if value.isdigit() else 999
    )


def _get_handshake_observations(packets):
    """Collect handshake messages with their packet direction."""

    observations = []

    for packet in packets:
        handshake_types = _split_values(
            packet.get("tls.handshake.type")
        )

        if not handshake_types:
            continue

        source_ip = (
            packet.get("ip.src")
            or packet.get("ipv6.src")
        )

        destination_ip = (
            packet.get("ip.dst")
            or packet.get("ipv6.dst")
        )

        source_port = (
            packet.get("tcp.srcport")
            or packet.get("udp.srcport")
        )

        destination_port = (
            packet.get("tcp.dstport")
            or packet.get("udp.dstport")
        )

        for handshake_type in handshake_types:
            observations.append({
                "handshake_type": handshake_type,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "source_port": source_port,
                "destination_port": destination_port,
                "frame_number": packet.get("frame.number"),
            })

    return observations



def _get_handshake_roles(observations):
    """
    Infer client and server endpoints from TLS Hello messages.

    ClientHello and ServerHello provide directional evidence.
    A single Hello message gives partial identification.
    Conflicting endpoint observations are marked ambiguous.
    """

    client_candidates = []
    server_candidates = []

    client_hello_observed = False
    server_hello_observed = False

    for observation in observations:
        source_ip = observation.get("source_ip")
        source_port = observation.get("source_port")
        destination_ip = observation.get("destination_ip")
        destination_port = observation.get("destination_port")

        if not all((
            source_ip,
            source_port,
            destination_ip,
            destination_port,
        )):
            continue

        source = (str(source_ip), str(source_port))
        destination = (
            str(destination_ip),
            str(destination_port)
        )

        handshake_type = observation.get("handshake_type")

        if handshake_type == "1":
            client_hello_observed = True
            client_candidates.append(source)
            server_candidates.append(destination)

        elif handshake_type == "2":
            server_hello_observed = True
            server_candidates.append(source)
            client_candidates.append(destination)

    unique_clients = set(client_candidates)
    unique_servers = set(server_candidates)

    if (
        len(unique_clients) > 1
        or len(unique_servers) > 1
        or bool(unique_clients & unique_servers)
    ):
        status = "ambiguous"

    elif client_hello_observed and server_hello_observed:
        status = "identified"

    elif client_hello_observed or server_hello_observed:
        status = "partially_identified"

    else:
        status = "not_observed"

    client = None
    server = None

    if len(unique_clients) == 1:
        ip, port = next(iter(unique_clients))
        client = {"ip": ip, "port": port}

    if len(unique_servers) == 1:
        ip, port = next(iter(unique_servers))
        server = {"ip": ip, "port": port}

    return {
        "status": status,
        "client": client,
        "server": server,
    }



def _get_extension_information(packets):
    """Extract observed TLS extension types."""

    extension_ids = set()

    for packet in packets:
        extension_ids.update(
            _split_values(
                packet.get("tls.handshake.extension.type")
            )
        )

    extensions = []

    for extension_id in sorted(
        extension_ids,
        key=lambda value: int(value) if value.isdigit() else 999999
    ):
        extensions.append({
            "id": extension_id,
            "name": EXTENSION_TYPES.get(
                extension_id,
                "unknown_extension"
            )
        })

    return extensions


def _get_supported_groups(packets):
    """Extract client-advertised supported groups."""

    groups = set()

    for packet in packets:
        handshake_types = _split_values(
            packet.get("tls.handshake.type")
        )

        if "1" not in handshake_types:
            continue

        groups.update(
            _split_values(
                packet.get(
                    "tls.handshake.extensions_supported_group"
                )
            )
        )

    return [
        {
            "id": group,
            "name": SUPPORTED_GROUPS.get(
                group.lower(),
                "unknown_group"
            )
        }
        for group in sorted(groups)
    ]


def _get_key_share_groups(packets):
    """Extract visible TLS key-share groups."""

    groups = set()

    for packet in packets:
        groups.update(
            _split_values(
                packet.get(
                    "tls.handshake.extensions_key_share_group"
                )
            )
        )

    return [
        {
            "id": group,
            "name": SUPPORTED_GROUPS.get(
                group.lower(),
                "unknown_group"
            )
        }
        for group in sorted(groups)
    ]


def _get_signature_algorithms(packets):
    """Extract and decode client-advertised TLS signature schemes."""

    algorithms = set()

    for packet in packets:
        handshake_types = _split_values(
            packet.get("tls.handshake.type")
        )

        if "1" not in handshake_types:
            continue

        algorithms.update(
            item.lower()
            for item in _split_values(
                packet.get("tls.handshake.sig_hash_alg")
            )
        )

    return [
        {
            "id": algorithm,
            "name": SIGNATURE_SCHEMES.get(
                algorithm,
                "unknown_signature_scheme"
            )
        }
        for algorithm in sorted(algorithms)
    ]


def _get_alpn_information(packets):
    """Collect ALPN values with their associated handshake types."""

    observations = []

    for packet in packets:
        values = _split_values(
            packet.get("tls.handshake.extensions_alpn_str")
        )

        if not values:
            continue

        handshake_types = _split_values(
            packet.get("tls.handshake.type")
        )

        for value in values:
            observations.append({
                "protocol": value,
                "handshake_types": [
                    HANDSHAKE_TYPES.get(item, "Unknown")
                    for item in handshake_types
                ],
                "frame_number": packet.get("frame.number")
            })

    return observations



def _get_handshake_status(
    handshake_observations,
    handshake_roles,
    alerts
):
    """
    Classify observed TLS handshake progress.

    Finished messages are classified by packet direction when
    client/server endpoints can be identified.

    Missing messages do not automatically prove failure.
    """

    observed = {
        item.get("handshake_type")
        for item in handshake_observations
    }

    client_hello = "1" in observed
    server_hello = "2" in observed
    finished = "20" in observed

    client_endpoint = handshake_roles.get("client")
    server_endpoint = handshake_roles.get("server")

    client_finished = False
    server_finished = False
    unclassified_finished_count = 0

    for item in handshake_observations:
        if item.get("handshake_type") != "20":
            continue

        source = (
            item.get("source_ip"),
            str(item.get("source_port"))
            if item.get("source_port") is not None else None
        )

        client = (
            client_endpoint.get("ip"),
            str(client_endpoint.get("port"))
        ) if client_endpoint else None

        server = (
            server_endpoint.get("ip"),
            str(server_endpoint.get("port"))
        ) if server_endpoint else None

        if client and source == client:
            client_finished = True

        elif server and source == server:
            server_finished = True

        else:
            unclassified_finished_count += 1

    fatal_alert = any(
        "2" in alert.get("level", [])
        for alert in alerts
    )

    warning_alert = any(
        "1" in alert.get("level", [])
        for alert in alerts
    )

    if fatal_alert:
        status = "fatal_alert_observed"

    elif not client_hello:
        status = "not_observed"

    elif not server_hello:
        status = "incomplete_or_server_hello_not_observed"

    elif finished:
        status = "finished_message_observed"

    else:
        status = "server_hello_observed_completion_unconfirmed"

    if client_finished and server_finished:
        completion_status = "both_finished_messages_observed"
    elif client_finished:
        completion_status = "client_finished_observed"
    elif server_finished:
        completion_status = "server_finished_observed"
    elif finished:
        completion_status = "finished_direction_unconfirmed"
    else:
        completion_status = "completion_unconfirmed"

    return {
        "client_hello_observed": client_hello,
        "server_hello_observed": server_hello,
        "finished_message_observed": finished,
        "client_finished_observed": client_finished,
        "server_finished_observed": server_finished,
        "unclassified_finished_count": unclassified_finished_count,
        "fatal_alert_observed": fatal_alert,
        "warning_alert_observed": warning_alert,
        "handshake_completion_status": completion_status,
        "status": status,
        "confirmed_failure": fatal_alert,
    }



def analyze_tls_connections(packets):
    """
    Analyze TLS handshake metadata for each TCP/UDP stream.

    Only observable handshake information is reported.
    Missing messages are not automatically classified as failures.
    """

    connections = defaultdict(list)

    # Group packets by stream.
    for packet in packets:

        tcp_stream = packet.get("tcp.stream")
        udp_stream = packet.get("udp.stream")

        if tcp_stream is not None and tcp_stream != "":
            key = ("TCP", str(tcp_stream))

        elif udp_stream is not None and udp_stream != "":
            key = ("UDP", str(udp_stream))

        else:
            continue

        connections[key].append(packet)

    results = []

    for connection_id, connection_packets in connections.items():

        handshake_types = _get_handshake_types(
            connection_packets
        )

        handshake_observations = _get_handshake_observations(
            connection_packets
        )

        handshake_roles = _get_handshake_roles(
            handshake_observations
        )

        # Ignore streams with no observable TLS handshake.
        if not handshake_types:
            continue

        handshake_messages = [
            {
                "id": item,
                "name": HANDSHAKE_TYPES.get(item, "Unknown")
            }
            for item in handshake_types
        ]

        extensions = _get_extension_information(
            connection_packets
        )

        supported_groups = _get_supported_groups(
            connection_packets
        )

        key_share_groups = _get_key_share_groups(
            connection_packets
        )

        signature_algorithms = _get_signature_algorithms(
            connection_packets
        )

        alpn = _get_alpn_information(
            connection_packets
        )

        # TCP reliability information.
        retransmissions = 0
        duplicate_acks = 0
        resets = 0
        alerts = []

        for packet in connection_packets:

            retransmissions += int(
                bool(_split_values(
                    packet.get("tcp.analysis.retransmission")
                ))
            )

            duplicate_acks += int(
                bool(_split_values(
                    packet.get("tcp.analysis.duplicate_ack")
                ))
            )

            resets += int(
                bool(_split_values(
                    packet.get("tcp.flags.reset")
                ))
            )

            alert_description = packet.get(
                "tls.alert_message.desc"
            )

            alert_level = packet.get(
                "tls.alert_message.level"
            )

            if alert_description or alert_level:
                alerts.append({
                    "description": _split_values(
                        alert_description
                    ),
                    "level": _split_values(alert_level),
                    "frame_number": packet.get("frame.number")
                })

        # Classify handshake only after extracting alerts.
        handshake_status = _get_handshake_status(
            handshake_observations,
            handshake_roles,
            alerts
        )

        results.append({
            "connection_id": str(connection_id),
            "transport": connection_id[0],
            "packet_count": len(connection_packets),

            "handshake_messages": handshake_messages,
            "handshake_observations": handshake_observations,
            "handshake_roles": handshake_roles,
            "handshake_status": handshake_status,

            "extensions": extensions,
            "supported_groups": supported_groups,
            "key_share_groups": key_share_groups,
            "signature_algorithms": signature_algorithms,
            "alpn_observations": alpn,

            "tls_alerts": alerts,

            "tcp_retransmission_count": retransmissions,
            "tcp_duplicate_ack_count": duplicate_acks,
            "tcp_reset_count": resets,
        })

    return results

