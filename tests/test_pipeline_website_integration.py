
from analyzer import pipeline


def setup_pipeline(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "validate_capture_file",
        lambda path: {
            "valid": True,
            "file_path": path,
            "file_name": "sample.pcap",
        },
    )

    monkeypatch.setattr(
        pipeline,
        "extract_packets",
        lambda path, limit=None: {
            "success": True,
            "packets": [
                {
                    "frame.number": "1",
                    "ip.src": "192.168.1.10",
                    "ip.dst": "93.184.216.34",
                    "tcp.srcport": "50000",
                    "tcp.dstport": "443",
                    "tcp.stream": "1",
                    "tls.handshake.extensions_server_name": "example.com",
                }
            ],
        },
    )

    monkeypatch.setattr(
        pipeline,
        "extract_features",
        lambda packets: [
            {
                "connection_id": "('TCP', '1')",
                "source_ip": "192.168.1.10",
                "destination_ip": "93.184.216.34",
                "transport_protocol": "TCP",
            }
        ],
    )

    monkeypatch.setattr(
        pipeline,
        "analyze_connections",
        lambda connections: [],
    )

    monkeypatch.setattr(
        pipeline,
        "aggregate_traffic_windows",
        lambda packets, window_seconds: {
            "windows": [],
        },
    )

    monkeypatch.setattr(
        pipeline,
        "track_dns",
        lambda packets: {
            "hostname_to_ips": {},
            "dns_transactions": [],
        },
    )

    monkeypatch.setattr(
        pipeline,
        "identify_websites",
        lambda packets, connections, dns_result: {
            "success": True,
            "total_connections": 1,
            "identified_count": 1,
            "probable_count": 0,
            "unknown_count": 0,
            "connections": [],
            "unassigned_frame_numbers": [],
        },
    )


def test_pipeline_runs_website_identification(monkeypatch):
    setup_pipeline(monkeypatch)

    result = pipeline.run_analysis("sample.pcap")

    assert result["success"] is True
    assert result["dns"]["hostname_to_ips"] == {}
    assert result["website_identification"]["identified_count"] == 1
    assert result["separation"] is None


def test_pipeline_does_not_export_by_default(monkeypatch):
    setup_pipeline(monkeypatch)

    def unexpected_export(*args, **kwargs):
        raise AssertionError("Packet export should not run.")

    monkeypatch.setattr(
        pipeline,
        "separate_packets",
        unexpected_export,
    )

    result = pipeline.run_analysis("sample.pcap")

    assert result["success"] is True
    assert result["separation"] is None


def test_pipeline_exports_when_enabled(monkeypatch):
    setup_pipeline(monkeypatch)

    export_calls = []

    def fake_export(capture_file, identification_result, output_directory):
        export_calls.append(output_directory)
        return {
            "success": True,
            "files": [
                {
                    "name": "example.com",
                    "path": "captures/example.com.pcapng",
                    "packet_count": 1,
                }
            ],
            "errors": [],
        }

    monkeypatch.setattr(
        pipeline,
        "separate_packets",
        fake_export,
    )

    result = pipeline.run_analysis(
        "sample.pcap",
        separate_by_hostname=True,
        output_directory="test_captures",
    )

    assert result["success"] is True
    assert export_calls == ["test_captures"]
    assert result["separation"]["success"] is True


def test_pipeline_continues_when_export_reports_errors(monkeypatch):
    setup_pipeline(monkeypatch)

    monkeypatch.setattr(
        pipeline,
        "separate_packets",
        lambda *args, **kwargs: {
            "success": False,
            "message": "Packet separation completed with errors.",
            "files": [],
            "errors": [{"name": "example.com", "message": "Editcap failed."}],
        },
    )

    result = pipeline.run_analysis(
        "sample.pcap",
        separate_by_hostname=True,
    )

    assert result["success"] is True
    assert result["separation"]["success"] is False
    assert result["findings"] == []
    # The fixture has one flow, below the five-flow minimum.
    assert result["ml_status"] == "insufficient_data"
