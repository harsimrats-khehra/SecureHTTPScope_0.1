
from analyzer.website_identifier import identify_websites


def make_packet(**overrides):
    packet = {
        "frame.number": "1",
        "ip.src": "192.168.1.10",
        "ip.dst": "93.184.216.34",
        "tcp.srcport": "50000",
        "tcp.dstport": "443",
        "tcp.stream": "1",
        "udp.stream": "",
        "tls.handshake.extensions_server_name": "",
    }
    packet.update(overrides)
    return packet


def test_identifies_connection_using_tls_sni():
    packets = [
        make_packet(),
        make_packet(
            **{
                "frame.number": "2",
                "tls.handshake.extensions_server_name": "example.com",
            }
        ),
    ]

    connections = [
        {
            "connection_id": "('TCP', '1')",
            "source_ip": "192.168.1.10",
            "destination_ip": "93.184.216.34",
            "transport_protocol": "TCP",
        }
    ]

    result = identify_websites(packets, connections, {})

    assert result["identified_count"] == 1
    assert result["connections"][0]["hostname"] == "example.com"
    assert result["connections"][0]["confidence"] == "identified"
    assert result["connections"][0]["evidence"] == "tls_sni"
    assert result["connections"][0]["packet_count"] == 2


def test_identifies_probable_hostname_using_unique_dns_ip():
    packets = [make_packet()]

    dns_result = {
        "hostname_to_ips": {
            "example.com": ["93.184.216.34"]
        }
    }

    result = identify_websites(packets, [], dns_result)

    connection = result["connections"][0]

    assert connection["hostname"] == "example.com"
    assert connection["confidence"] == "probable"
    assert connection["evidence"] == "unique_dns_ip_match"


def test_marks_multiple_sni_hostnames_as_unknown():
    packets = [
        make_packet(
            **{
                "tls.handshake.extensions_server_name": (
                    "example.com,google.com"
                )
            }
        )
    ]

    result = identify_websites(packets, [], {})

    connection = result["connections"][0]

    assert connection["hostname"] is None
    assert connection["confidence"] == "unknown"
    assert connection["evidence"] == "multiple_sni_hostnames"


def test_marks_connection_without_hostname_evidence_as_unknown():
    packets = [make_packet()]

    result = identify_websites(packets, [], {})

    connection = result["connections"][0]

    assert connection["hostname"] is None
    assert connection["confidence"] == "unknown"
    assert connection["evidence"] == "no_hostname_evidence"


def test_tracks_packets_without_ip_endpoints_as_unassigned():
    packets = [
        {
            "frame.number": "10",
            "ip.src": "",
            "ip.dst": "",
        }
    ]

    result = identify_websites(packets, [], {})

    assert result["total_connections"] == 0
    assert result["unassigned_frame_numbers"] == ["10"]


def test_handles_empty_input():
    result = identify_websites([], [], {})

    assert result["success"] is True
    assert result["total_connections"] == 0
    assert result["identified_count"] == 0
    assert result["probable_count"] == 0
    assert result["unknown_count"] == 0
