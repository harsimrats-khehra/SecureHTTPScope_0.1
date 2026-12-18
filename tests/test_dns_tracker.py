
from analyzer.dns_tracker import track_dns


def make_dns_packet(**overrides):
    packet = {
        "dns.qry.name": "example.com",
        "dns.id": "1234",
        "ip.src": "192.168.1.10",
        "ip.dst": "8.8.8.8",
        "dns.flags.response": "0",
        "dns.a": "",
        "dns.aaaa": "",
        "frame.number": "1",
    }
    packet.update(overrides)
    return packet


def test_track_dns_matches_query_and_response():
    packets = [
        make_dns_packet(),
        make_dns_packet(
            **{
                "ip.src": "8.8.8.8",
                "ip.dst": "192.168.1.10",
                "dns.flags.response": "1",
                "dns.a": "93.184.216.34",
                "frame.number": "2",
            }
        ),
    ]

    result = track_dns(packets)

    assert result["hostname_to_ips"] == {
        "example.com": ["93.184.216.34"]
    }
    assert len(result["dns_transactions"]) == 1
    assert result["dns_transactions"][0]["query_frame"] == "1"
    assert result["dns_transactions"][0]["response_frame"] == "2"


def test_track_dns_handles_aaaa_records():
    packets = [
        make_dns_packet(),
        make_dns_packet(
            **{
                "ip.src": "8.8.8.8",
                "ip.dst": "192.168.1.10",
                "dns.flags.response": "1",
                "dns.aaaa": "2606:2800:220:1:248:1893:25c8:1946",
                "frame.number": "2",
            }
        ),
    ]

    result = track_dns(packets)

    assert result["hostname_to_ips"]["example.com"] == [
        "2606:2800:220:1:248:1893:25c8:1946"
    ]


def test_track_dns_ignores_unmatched_response():
    packets = [
        make_dns_packet(
            **{
                "dns.flags.response": "1",
                "dns.a": "93.184.216.34",
            }
        )
    ]

    result = track_dns(packets)

    assert result["hostname_to_ips"] == {}
    assert result["dns_transactions"] == []


def test_track_dns_ignores_local_names():
    packets = [
        make_dns_packet(
            **{"dns.qry.name": "_googlecast._tcp.local"}
        ),
    ]

    result = track_dns(packets)

    assert result["hostname_to_ips"] == {}
    assert result["dns_transactions"] == []


def test_track_dns_handles_empty_packets():
    result = track_dns([])

    assert result["hostname_to_ips"] == {}
    assert result["dns_transactions"] == []
