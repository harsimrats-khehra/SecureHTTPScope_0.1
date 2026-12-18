
from collections import defaultdict


def _flag_is_set(value):
    if value is None:
        return False

    return any(
        item.strip().lower() in {"1", "true", "yes"}
        for item in str(value).split(",")
    )


def _endpoint(packet, source=True):
    if source:
        ip = packet.get("ip.src") or packet.get("ipv6.src")
        port = packet.get("tcp.srcport") or packet.get("udp.srcport")
    else:
        ip = packet.get("ip.dst") or packet.get("ipv6.dst")
        port = packet.get("tcp.dstport") or packet.get("udp.dstport")

    return ip, port


def build_ml_flows(packets):
    """
    Convert existing TShark packet dictionaries into the
    11-feature flow schema expected by the teammate's ML model.
    """

    if not isinstance(packets, list):
        raise TypeError("Packets must be supplied as a list.")

    groups = defaultdict(list)

    for packet in packets:
        if not isinstance(packet, dict):
            continue

        source_ip = packet.get("ip.src") or packet.get("ipv6.src")
        destination_ip = packet.get("ip.dst") or packet.get("ipv6.dst")

        if not source_ip or not destination_ip:
            continue

        tcp_stream = packet.get("tcp.stream")
        udp_stream = packet.get("udp.stream")

        if tcp_stream not in (None, ""):
            transport = "TCP"
            stream_id = tcp_stream
            key = (transport, str(stream_id))
        elif udp_stream not in (None, ""):
            transport = "UDP"
            stream_id = udp_stream
            key = (transport, str(stream_id))
        else:
            transport = "OTHER"
            endpoints = sorted([
                _endpoint(packet, True),
                _endpoint(packet, False),
            ])
            key = (transport, *endpoints)

        groups[key].append(packet)

    flows = []

    for key, flow_packets in groups.items():
        timestamps = []
        sizes = []

        tls_packets = 0
        dns_packets = 0
        retransmissions = 0
        resets = 0
        tls_alert_count = 0

        for packet in flow_packets:
            timestamp = packet.get("frame.time_epoch")
            if timestamp is not None:
                try:
                    timestamps.append(float(timestamp))
                except (TypeError, ValueError):
                    pass

            packet_size = packet.get("frame.len")
            if packet_size is not None:
                try:
                    size = int(packet_size)
                    if size >= 0:
                        sizes.append(size)
                except (TypeError, ValueError):
                    pass

            protocols = set(
                (packet.get("frame.protocols") or "").lower().split(":")
            )

            if protocols.intersection({"tls", "quic"}):
                tls_packets += 1

            if "dns" in protocols:
                dns_packets += 1

            retransmissions += int(
                _flag_is_set(
                    packet.get("tcp.analysis.retransmission")
                )
            )

            resets += int(
                _flag_is_set(packet.get("tcp.flags.reset"))
            )

            if (
                packet.get("tls.alert_message.level")
                or packet.get("tls.alert_message.desc")
            ):
                tls_alert_count += 1

        packet_count = len(flow_packets)
        total_bytes = sum(sizes)

        duration = (
            max(timestamps) - min(timestamps)
            if len(timestamps) >= 2 else 0.0
        )

        flow_id = str(key)

        flows.append({
            "flow": flow_id,
            "packets": packet_count,
            "bytes": total_bytes,
            "duration_seconds": round(duration, 6),
            "avg_packet_size": (
                round(total_bytes / len(sizes), 2)
                if sizes else 0.0
            ),
            "packets_per_second": (
                round(packet_count / duration, 4)
                if duration > 0 else 0.0
            ),
            "bytes_per_second": (
                round(total_bytes / duration, 4)
                if duration > 0 else 0.0
            ),
            "tls_packets": tls_packets,
            "dns_packets": dns_packets,
            "tcp_retransmissions": retransmissions,
            "tcp_resets": resets,
            "tls_alert_count": tls_alert_count,
        })

    return flows
