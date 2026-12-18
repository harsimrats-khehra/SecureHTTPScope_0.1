
from collections import defaultdict


def _split_values(value):
    """Split comma-separated TShark field values."""
    if not value:
        return []

    return [
        item.strip()
        for item in str(value).split(",")
        if item.strip()
    ]


def _is_response(value):
    """Interpret TShark DNS response flags."""
    return str(value).strip().lower() in {"1", "true", "yes"}


def track_dns(packets):
    """
    Correlate DNS queries and responses.

    Returns:
        dict:
            hostname_to_ips: Observed hostname-to-IP mappings.
            dns_transactions: Matched DNS query/response records.
    """

    pending_queries = defaultdict(list)
    hostname_to_ips = defaultdict(set)
    dns_transactions = []

    for packet in packets:
        hostname_values = _split_values(packet.get("dns.qry.name"))
        transaction_id = packet.get("dns.id")

        if not hostname_values or not transaction_id:
            continue

        source_ip = packet.get("ip.src") or packet.get("ipv6.src")
        destination_ip = packet.get("ip.dst") or packet.get("ipv6.dst")

        if not source_ip or not destination_ip:
            continue

        is_dns_response = _is_response(
            packet.get("dns.flags.response")
        )

        for hostname in hostname_values:
            if hostname.endswith(".local"):
                continue

            transaction_key = (
                transaction_id,
                hostname.lower()
            )

            if not is_dns_response:
                pending_queries[transaction_key].append({
                    "hostname": hostname,
                    "query_source": source_ip,
                    "query_destination": destination_ip,
                    "frame_number": packet.get("frame.number"),
                })

                continue

            queries = pending_queries.get(transaction_key)

            if not queries:
                continue

            query = queries.pop(0)

            resolved_ips = (
                _split_values(packet.get("dns.a"))
                + _split_values(packet.get("dns.aaaa"))
            )

            for ip_address in resolved_ips:
                hostname_to_ips[hostname.lower()].add(ip_address)

            dns_transactions.append({
                "hostname": hostname,
                "transaction_id": transaction_id,
                "query_frame": query["frame_number"],
                "response_frame": packet.get("frame.number"),
                "resolved_ips": sorted(set(resolved_ips)),
                "query_source": query["query_source"],
                "response_source": source_ip,
            })

    return {
        "hostname_to_ips": {
            hostname: sorted(ip_addresses)
            for hostname, ip_addresses in hostname_to_ips.items()
        },
        "dns_transactions": dns_transactions,
    }
