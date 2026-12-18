
import pytest

from analyzer.tls_analyzer import analyze_tls_connections


def make_packet(
    frame_number="1",
    tcp_stream="0",
    handshake_type=None,
    **extra
):
    packet = {
        "frame.number": frame_number,
        "tcp.stream": tcp_stream,
        "udp.stream": None,
        "tls.handshake.type": handshake_type,
    }

    packet.update(extra)

    return packet


def test_empty_packet_list():
    assert analyze_tls_connections([]) == []


def test_client_hello_extraction():
    packets = [
        make_packet(
            handshake_type="1",
            **{
                "tls.handshake.extensions_supported_group":
                    "0x001d,0x0017,0x0018",
                "tls.handshake.sig_hash_alg":
                    "0x0804,0x0805,0x0403",
            }
        )
    ]

    result = analyze_tls_connections(packets)

    assert len(result) == 1

    connection = result[0]

    assert connection["handshake_status"]["client_hello_observed"]
    assert not connection["handshake_status"]["server_hello_observed"]

    assert {
        group["name"]
        for group in connection["supported_groups"]
    } == {
        "x25519",
        "secp256r1",
        "secp384r1",
    }

    assert connection["signature_algorithms"] == [
        {
            "id": "0x0403",
            "name": "ecdsa_secp256r1_sha256",
        },
        {
            "id": "0x0804",
            "name": "rsa_pss_rsae_sha256",
        },
        {
            "id": "0x0805",
            "name": "rsa_pss_rsae_sha384",
        },
    ]


def test_server_hello_and_finished_observed():
    packets = [
        make_packet(
            frame_number="1",
            handshake_type="1",
        ),
        make_packet(
            frame_number="2",
            handshake_type="2",
        ),
        make_packet(
            frame_number="3",
            handshake_type="20",
        ),
    ]

    result = analyze_tls_connections(packets)

    status = result[0]["handshake_status"]

    assert status["client_hello_observed"]
    assert status["server_hello_observed"]
    assert status["finished_message_observed"]
    assert status["status"] == "finished_message_observed"


def test_missing_server_hello_is_not_confirmed_failure():
    packets = [
        make_packet(handshake_type="1")
    ]

    result = analyze_tls_connections(packets)

    status = result[0]["handshake_status"]

    assert status["status"] == (
        "incomplete_or_server_hello_not_observed"
    )

    assert status["confirmed_failure"] is False


def test_extension_names_are_decoded():
    packets = [
        make_packet(
            handshake_type="1",
            **{
                "tls.handshake.extension.type":
                    "10,11,13,16,43,51"
            }
        )
    ]

    result = analyze_tls_connections(packets)

    extension_names = {
        item["name"]
        for item in result[0]["extensions"]
    }

    assert "supported_groups" in extension_names
    assert "ec_point_formats" in extension_names
    assert "signature_algorithms" in extension_names
    assert "application_layer_protocol_negotiation" in extension_names
    assert "supported_versions" in extension_names
    assert "key_share" in extension_names


def test_key_share_group_extraction():
    packets = [
        make_packet(
            handshake_type="2",
            **{
                "tls.handshake.extensions_key_share_group":
                    "0x001d"
            }
        )
    ]

    result = analyze_tls_connections(packets)

    assert result[0]["key_share_groups"] == [
        {
            "id": "0x001d",
            "name": "x25519",
        }
    ]


def test_alpn_observation():
    packets = [
        make_packet(
            frame_number="10",
            handshake_type="1",
            **{
                "tls.handshake.extensions_alpn_str":
                    "h2,http/1.1"
            }
        )
    ]

    result = analyze_tls_connections(packets)

    observations = result[0]["alpn_observations"]

    assert len(observations) == 2
    assert observations[0]["protocol"] == "h2"
    assert observations[0]["handshake_types"] == ["ClientHello"]


def test_tls_alert_extraction():
    packets = [
        make_packet(
            handshake_type="2",
            **{
                "tls.alert_message.level": "2",
                "tls.alert_message.desc": "40",
            }
        )
    ]

    result = analyze_tls_connections(packets)

    assert len(result[0]["tls_alerts"]) == 1

    alert = result[0]["tls_alerts"][0]

    assert alert["level"] == ["2"]
    assert alert["description"] == ["40"]


def test_tcp_reliability_indicators():
    packets = [
        make_packet(
            handshake_type="1",
            **{
                "tcp.analysis.retransmission": "1",
                "tcp.analysis.duplicate_ack": "1",
                "tcp.flags.reset": "1",
            }
        )
    ]

    result = analyze_tls_connections(packets)

    connection = result[0]

    assert connection["tcp_retransmission_count"] == 1
    assert connection["tcp_duplicate_ack_count"] == 1
    assert connection["tcp_reset_count"] == 1


def test_multiple_streams_are_separated():
    packets = [
        make_packet(
            frame_number="1",
            tcp_stream="0",
            handshake_type="1",
        ),
        make_packet(
            frame_number="2",
            tcp_stream="1",
            handshake_type="1",
        ),
    ]

    result = analyze_tls_connections(packets)

    assert len(result) == 2
    assert result[0]["connection_id"] != result[1]["connection_id"]


def test_udp_stream_is_supported():
    packet = make_packet(
        frame_number="1",
        tcp_stream=None,
        handshake_type="1",
    )

    packet["udp.stream"] = "5"

    result = analyze_tls_connections([packet])

    assert len(result) == 1
    assert result[0]["transport"] == "UDP"


def test_unknown_extension_is_preserved():
    packets = [
        make_packet(
            handshake_type="1",
            **{
                "tls.handshake.extension.type": "9999"
            }
        )
    ]

    result = analyze_tls_connections(packets)

    assert result[0]["extensions"] == [
        {
            "id": "9999",
            "name": "unknown_extension",
        }
    ]
def test_unknown_signature_scheme_is_preserved():
    packets = [
        make_packet(
            handshake_type="1",
            **{
                "tls.handshake.sig_hash_alg": "0x9999"
            }
        )
    ]

    result = analyze_tls_connections(packets)

    assert len(result) == 1

    assert result[0]["signature_algorithms"] == [
        {
            "id": "0x9999",
            "name": "unknown_signature_scheme",
        }
    ]

def test_client_server_roles_are_identified():
    packets = [
        make_packet(
            frame_number="1",
            handshake_type="1",
            **{
                "ip.src": "192.168.1.10",
                "ip.dst": "93.184.216.34",
                "tcp.srcport": "51500",
                "tcp.dstport": "443",
            }
        ),
        make_packet(
            frame_number="2",
            handshake_type="2",
            **{
                "ip.src": "93.184.216.34",
                "ip.dst": "192.168.1.10",
                "tcp.srcport": "443",
                "tcp.dstport": "51500",
            }
        ),
    ]

    result = analyze_tls_connections(packets)
    roles = result[0]["handshake_roles"]

    assert roles["status"] == "identified"
    assert roles["client"] == {
        "ip": "192.168.1.10",
        "port": "51500",
    }
    assert roles["server"] == {
        "ip": "93.184.216.34",
        "port": "443",
    }


def test_client_only_role_is_partially_identified():
    packets = [
        make_packet(
            handshake_type="1",
            **{
                "ip.src": "192.168.1.10",
                "ip.dst": "93.184.216.34",
                "tcp.srcport": "51500",
                "tcp.dstport": "443",
            }
        )
    ]

    result = analyze_tls_connections(packets)
    roles = result[0]["handshake_roles"]

    assert roles["status"] == "partially_identified"
    assert roles["client"]["ip"] == "192.168.1.10"
    assert roles["server"]["ip"] == "93.184.216.34"


def test_conflicting_client_endpoints_are_ambiguous():
    packets = [
        make_packet(
            frame_number="1",
            handshake_type="1",
            **{
                "ip.src": "192.168.1.10",
                "ip.dst": "93.184.216.34",
                "tcp.srcport": "51500",
                "tcp.dstport": "443",
            }
        ),
        make_packet(
            frame_number="2",
            handshake_type="1",
            **{
                "ip.src": "192.168.1.20",
                "ip.dst": "93.184.216.34",
                "tcp.srcport": "51501",
                "tcp.dstport": "443",
            }
        ),
    ]

    result = analyze_tls_connections(packets)
    roles = result[0]["handshake_roles"]

    assert roles["status"] == "ambiguous"


def test_missing_endpoint_information_is_not_identified():
    packets = [
        make_packet(handshake_type="1")
    ]

    result = analyze_tls_connections(packets)
    roles = result[0]["handshake_roles"]

    assert roles["status"] == "not_observed"
    assert roles["client"] is None
    assert roles["server"] is None

def test_client_finished_is_identified_by_direction():
    packets = [
        make_packet(
            frame_number="1",
            handshake_type="1",
            **{
                "ip.src": "192.168.1.10",
                "ip.dst": "93.184.216.34",
                "tcp.srcport": "51500",
                "tcp.dstport": "443",
            }
        ),
        make_packet(
            frame_number="2",
            handshake_type="2",
            **{
                "ip.src": "93.184.216.34",
                "ip.dst": "192.168.1.10",
                "tcp.srcport": "443",
                "tcp.dstport": "51500",
            }
        ),
        make_packet(
            frame_number="3",
            handshake_type="20",
            **{
                "ip.src": "192.168.1.10",
                "ip.dst": "93.184.216.34",
                "tcp.srcport": "51500",
                "tcp.dstport": "443",
            }
        ),
    ]

    result = analyze_tls_connections(packets)
    status = result[0]["handshake_status"]

    assert status["client_finished_observed"] is True
    assert status["server_finished_observed"] is False
    assert status["handshake_completion_status"] == (
        "client_finished_observed"
    )


def test_server_finished_is_identified_by_direction():
    packets = [
        make_packet(
            handshake_type="1",
            **{
                "ip.src": "192.168.1.10",
                "ip.dst": "93.184.216.34",
                "tcp.srcport": "51500",
                "tcp.dstport": "443",
            }
        ),
        make_packet(
            handshake_type="2",
            **{
                "ip.src": "93.184.216.34",
                "ip.dst": "192.168.1.10",
                "tcp.srcport": "443",
                "tcp.dstport": "51500",
            }
        ),
        make_packet(
            handshake_type="20",
            **{
                "ip.src": "93.184.216.34",
                "ip.dst": "192.168.1.10",
                "tcp.srcport": "443",
                "tcp.dstport": "51500",
            }
        ),
    ]

    result = analyze_tls_connections(packets)
    status = result[0]["handshake_status"]

    assert status["client_finished_observed"] is False
    assert status["server_finished_observed"] is True
    assert status["handshake_completion_status"] == (
        "server_finished_observed"
    )


def test_fatal_tls_alert_is_classified():
    packets = [
        make_packet(
            handshake_type="1",
            **{
                "tls.alert_message.level": "2",
                "tls.alert_message.desc": "40",
            }
        )
    ]

    result = analyze_tls_connections(packets)
    status = result[0]["handshake_status"]

    assert status["fatal_alert_observed"] is True
    assert status["confirmed_failure"] is True
    assert status["status"] == "fatal_alert_observed"


def test_warning_tls_alert_is_not_confirmed_failure():
    packets = [
        make_packet(
            handshake_type="1",
            **{
                "tls.alert_message.level": "1",
                "tls.alert_message.desc": "0",
            }
        )
    ]

    result = analyze_tls_connections(packets)
    status = result[0]["handshake_status"]

    assert status["warning_alert_observed"] is True
    assert status["fatal_alert_observed"] is False
    assert status["confirmed_failure"] is False
