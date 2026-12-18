
def _split_values(value):
    """Split comma-separated TShark values."""
    if not value:
        return []

    return [
        item.strip()
        for item in str(value).split(",")
        if item.strip()
    ]


def _get_connection_key(packet):
    """Use the same connection grouping strategy as feature_extractor."""

    source_ip = packet.get("ip.src") or packet.get("ipv6.src")
    destination_ip = packet.get("ip.dst") or packet.get("ipv6.dst")

    if not source_ip or not destination_ip:
        return None

    tcp_stream = packet.get("tcp.stream")
    udp_stream = packet.get("udp.stream")

    if tcp_stream is not None and tcp_stream != "":
        return ("TCP", tcp_stream)

    if udp_stream is not None and udp_stream != "":
        return ("UDP", udp_stream)

    source_port = packet.get("tcp.srcport") or packet.get("udp.srcport")
    destination_port = packet.get("tcp.dstport") or packet.get("udp.dstport")

    endpoints = sorted([
        (source_ip, source_port),
        (destination_ip, destination_port)
    ])

    return ("OTHER", *endpoints)


def identify_websites(packets, connections, dns_result):
    """
    Identify hostnames associated with network connections.

    Evidence priority:
        1. TLS SNI: identified
        2. Unique DNS hostname-to-IP match: probable
        3. Missing or ambiguous evidence: unknown

    Returns:
        dict containing website connection records and
        packets that could not be assigned to a connection.
    """

    dns_hostname_to_ips = (
        dns_result.get("hostname_to_ips", {})
        if dns_result else {}
    )

    # Build reverse DNS lookup:
    # IP address -> set of observed hostnames.
    ip_to_hostnames = {}

    for hostname, ip_addresses in dns_hostname_to_ips.items():
        for ip_address in ip_addresses:
            ip_to_hostnames.setdefault(
                ip_address, set()
            ).add(hostname.lower())

    # Index extracted connection features.
    connection_features = {
        item["connection_id"]: item
        for item in connections
    }

    grouped_packets = {}

    # Group packets using the feature extractor's connection keys.
    unassigned_frame_numbers = []

    for packet in packets:
        connection_key = _get_connection_key(packet)

        if connection_key is None:
            frame_number = packet.get("frame.number")

            if frame_number:
                unassigned_frame_numbers.append(frame_number)

            continue

        connection_id = str(connection_key)

        grouped_packets.setdefault(
            connection_id, []
        ).append(packet)

    website_connections = []

    for connection_id, connection_packets in grouped_packets.items():

        connection = connection_features.get(connection_id, {})

        # Collect TLS SNI observations.
        sni_hostnames = set()

        for packet in connection_packets:
            sni_values = _split_values(
                packet.get("tls.handshake.extensions_server_name")
            )

            for hostname in sni_values:
                sni_hostnames.add(hostname.lower())

        # Collect candidate DNS hostnames for either endpoint.
        endpoint_ips = set()

        for packet in connection_packets:
            for field in (
                "ip.src",
                "ip.dst",
                "ipv6.src",
                "ipv6.dst",
            ):
                address = packet.get(field)

                if address:
                    endpoint_ips.add(address)

        dns_candidates = set()

        for ip_address in endpoint_ips:
            dns_candidates.update(
                ip_to_hostnames.get(ip_address, set())
            )

        # Assign hostname and confidence.
        if len(sni_hostnames) == 1:
            hostname = next(iter(sni_hostnames))
            confidence = "identified"
            evidence = "tls_sni"

        elif len(sni_hostnames) > 1:
            hostname = None
            confidence = "unknown"
            evidence = "multiple_sni_hostnames"

        elif len(dns_candidates) == 1:
            hostname = next(iter(dns_candidates))
            confidence = "probable"
            evidence = "unique_dns_ip_match"

        else:
            hostname = None
            confidence = "unknown"

            evidence = (
                "ambiguous_dns_ip_match"
                if len(dns_candidates) > 1
                else "no_hostname_evidence"
            )

        frame_numbers = [
            packet.get("frame.number")
            for packet in connection_packets
            if packet.get("frame.number")
        ]

        website_connections.append({
            "connection_id": connection_id,
            "hostname": hostname,
            "confidence": confidence,
            "evidence": evidence,
            "frame_numbers": frame_numbers,
            "packet_count": len(connection_packets),
            "source_ip": connection.get("source_ip"),
            "destination_ip": connection.get("destination_ip"),
            "transport_protocol": connection.get(
                "transport_protocol"
            ),
        })

    return {
        "success": True,
        "total_connections": len(website_connections),
        "identified_count": sum(
            item["confidence"] == "identified"
            for item in website_connections
        ),
        "probable_count": sum(
            item["confidence"] == "probable"
            for item in website_connections
        ),
        "unknown_count": sum(
            item["confidence"] == "unknown"
            for item in website_connections
        ),
        "connections": website_connections,
        "unassigned_frame_numbers": unassigned_frame_numbers,
    }
