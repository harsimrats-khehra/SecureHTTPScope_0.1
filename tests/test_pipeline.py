from analyzer import pipeline


def fake_capture():
    return {
        "valid": True,
        "message": "Capture file validated successfully.",
        "file_name": "sample.pcap",
        "file_format": "PCAP",
        "file_size": 100,
        "file_path": "/tmp/sample.pcap",
    }


def fake_aggregation():
    features = {
        "duration": 10.0,
        "total_packets": 2.0,
        "total_bytes": 300.0,
        "avg_packet_size": 150.0,
        "packets_per_second": 0.2,
        "bytes_per_second": 30.0,
        "tls_handshakes": 1.0,
        "failed_handshakes": 0.0,
        "unique_destinations": 1.0,
    }

    return {
        "success": True,
        "window_seconds": 10,
        "total_packets_received": 2,
        "total_windows": 1,
        "windows": [
            {
                "window_index": 0,
                "window_start_epoch": 1000,
                "window_end_epoch": 1010,
                "features": features,
                "quality": {},
            }
        ],
    }


def setup_successful_pipeline(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "validate_capture_file",
        lambda path: fake_capture(),
    )

    monkeypatch.setattr(
        pipeline,
        "extract_packets",
        lambda path, limit=None: {
            "success": True,
            "message": "Packets extracted.",
            "total_packets": 2,
            "packets": [{"packet": 1}, {"packet": 2}],
        },
    )

    monkeypatch.setattr(
        pipeline,
        "extract_features",
        lambda packets: [{"connection_id": "tcp-0"}],
    )

    monkeypatch.setattr(
        pipeline,
        "analyze_connections",
        lambda connections: [{"rule_id": "TEST-001"}],
    )

    monkeypatch.setattr(
        pipeline,
        "aggregate_traffic_windows",
        lambda packets, window_seconds: fake_aggregation(),
    )


def test_pipeline_stops_when_capture_is_invalid(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "validate_capture_file",
        lambda path: {
            "valid": False,
            "message": "Invalid capture file.",
        },
    )

    result = pipeline.run_analysis("invalid.pcap")

    assert result["success"] is False
    assert result["stage"] == "validation"
    assert result["message"] == "Invalid capture file."






def test_pipeline_completes_successfully(monkeypatch):
    setup_successful_pipeline(monkeypatch)

    fake_flows = [
        {"flow": f"tcp-{i}", "packets": 5}
        for i in range(5)
    ]

    fake_ml_result = {
        "status": "complete",
        "mode": "exploratory_within_capture",
        "flow_count": 5,
        "anomaly_count": 1,
        "anomalies": [],
    }

    monkeypatch.setattr(
        pipeline,
        "build_ml_flows",
        lambda packets: fake_flows,
    )
    monkeypatch.setattr(
        pipeline,
        "analyze_ml_flows",
        lambda flows: fake_ml_result,
    )

    result = pipeline.run_analysis("sample.pcap")

    assert result["success"] is True
    assert result["packet_count"] == 2
    assert result["connection_count"] == 1
    assert result["window_seconds"] == 10
    assert len(result["findings"]) == 1
    assert len(result["windows"]) == 1
    assert result["ml_status"] == "complete"
    assert result["ml"]["anomaly_count"] == 1
    assert len(result["ml_flows"]) == 5


def test_pipeline_preserves_analysis_when_ml_is_unavailable(monkeypatch):
    setup_successful_pipeline(monkeypatch)

    monkeypatch.setattr(
        pipeline,
        "build_ml_flows",
        lambda packets: [{"flow": f"tcp-{i}"} for i in range(5)],
    )

    def unavailable_ml(flows):
        raise RuntimeError("ML analysis unavailable")

    monkeypatch.setattr(
        pipeline,
        "analyze_ml_flows",
        unavailable_ml,
    )

    result = pipeline.run_analysis("sample.pcap")

    assert result["success"] is True
    assert result["packet_count"] == 2
    assert len(result["findings"]) == 1
    assert result["ml_status"] == "unavailable"
    assert result["ml"]["status"] == "unavailable"
    assert result["ml_errors"]



def test_pipeline_reports_packet_parser_failure(monkeypatch):
    monkeypatch.setattr(
        pipeline,
        "validate_capture_file",
        lambda path: fake_capture(),
    )

    monkeypatch.setattr(
        pipeline,
        "extract_packets",
        lambda path, limit=None: {
            "success": False,
            "message": "TShark is not installed.",
            "total_packets": 0,
            "packets": [],
        },
    )

    result = pipeline.run_analysis("sample.pcap")

    assert result["success"] is False
    assert result["stage"] == "packet_parsing"
    assert "TShark" in result["message"]
