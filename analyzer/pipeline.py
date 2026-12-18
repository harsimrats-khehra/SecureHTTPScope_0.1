
from analyzer.input_handler import validate_capture_file
from analyzer.packet_parser import extract_packets
from analyzer.feature_extractor import extract_features
from analyzer.dns_tracker import track_dns
from analyzer.website_identifier import identify_websites
from analyzer.packet_separator import separate_packets
from analyzer.certificate_analyzer import analyze_capture_certificates
from analyzer.tls_analyzer import analyze_tls_connections
from analyzer.security_rules import analyze_connections
from analyzer.traffic_aggregator import (
    DEFAULT_WINDOW_SECONDS,
    aggregate_traffic_windows,
)
from analyzer.ml_flow_adapter import build_ml_flows
from analyzer.ml_engine import analyze as analyze_ml_flows

def run_analysis(
    capture_file,
    limit=None,
    separate_by_hostname=False,
    output_directory="captures",
):
    """Run the complete SecureHTTPScope analysis pipeline."""

    # Validate capture
    capture_info = validate_capture_file(capture_file)

    if not capture_info.get("valid"):
        return {
            "success": False,
            "stage": "validation",
            "message": capture_info.get(
                "message", "Invalid capture file."
            ),
        }

    # Extract packets
    try:
        parser_result = extract_packets(
            capture_info["file_path"],
            limit=limit,
        )
    except Exception as error:
        return {
            "success": False,
            "stage": "packet_parsing",
            "message": str(error),
            "capture": capture_info,
        }

    if not parser_result.get("success"):
        return {
            "success": False,
            "stage": "packet_parsing",
            "message": parser_result.get(
                "message", "Packet extraction failed."
            ),
            "capture": capture_info,
        }

    packets = parser_result.get("packets", [])

        # Analyze TLS handshake metadata independently
    try:
        tls_result = analyze_tls_connections(packets)

        tls_analysis = {
            "success": True,
            "message": "TLS analysis completed.",
            "total_connections": len(tls_result),
            "connections": tls_result,
        }

    except Exception as error:
        tls_analysis = {
            "success": False,
            "message": str(error),
            "total_connections": 0,
            "connections": [],
        }

    # Analyze visible TLS certificates independently
    try:
       certificate_result = analyze_capture_certificates(
    capture_info["file_path"],
    packets=packets,
    tls_connections=tls_analysis.get("connections", []),
)
    except Exception as error:
        certificate_result = {
            "success": False,
            "message": str(error),
            "total_certificates": 0,
            "analyzed_certificates": [],
        }

    # Extract connection features
    try:
        connections = extract_features(packets)
    except Exception as error:
        return {
            "success": False,
            "stage": "feature_extraction",
            "message": str(error),
            "capture": capture_info,
            "packet_count": len(packets),
            "certificates": certificate_result,
        }

    # Track DNS queries and identify websites
    try:
        dns_result = track_dns(packets)

        website_identification = identify_websites(
            packets,
            connections,
            dns_result,
        )

    except Exception as error:
        return {
            "success": False,
            "stage": "website_identification",
            "message": str(error),
            "capture": capture_info,
            "packet_count": len(packets),
            "connection_count": len(connections),
            "certificates": certificate_result,
        }

    # Optionally separate packets into hostname-specific captures
    separation_result = None

    if separate_by_hostname:
        separation_result = separate_packets(
            capture_info["file_path"],
            website_identification,
            output_directory=output_directory,
        )

    # Run security rules
    try:
        findings = analyze_connections(connections)
    except Exception as error:
        return {
            "success": False,
            "stage": "security_analysis",
            "message": str(error),
            "capture": capture_info,
            "packet_count": len(packets),
            "connection_count": len(connections),
            "certificates": certificate_result,
        }

    # Aggregate traffic into time windows
    try:
        aggregation = aggregate_traffic_windows(
            packets,
            window_seconds=DEFAULT_WINDOW_SECONDS,
        )
    except Exception as error:
        return {
            "success": False,
            "stage": "traffic_aggregation",
            "message": str(error),
            "capture": capture_info,
            "packet_count": len(packets),
            "connection_count": len(connections),
            "findings": findings,
            "certificates": certificate_result,
        }


   
    # Run connection-level ML anomaly detection. This stage is optional,
    # so a failure here must not discard the rest of the assessment.
    ml_flows = []
    ml_errors = []

    try:
        ml_flows = build_ml_flows(packets)

        if not ml_flows:
            ml_result = {
                "status": "not_run",
                "message": "No analyzable flows were found.",
                "flow_count": 0,
                "anomaly_count": 0,
                "anomalies": [],
            }
        else:
            ml_result = analyze_ml_flows(ml_flows)

    except Exception as error:
        ml_result = {
            "status": "unavailable",
            "message": str(error),
            "flow_count": len(ml_flows),
            "anomaly_count": 0,
            "anomalies": [],
        }
        ml_errors = [str(error)]

    ml_status = ml_result.get("status", "unavailable")

    # Keep traffic-window aggregation separate from flow-level ML
    window_results = aggregation.get("windows", [])



    return {
        "success": True,
        "message": "Traffic analysis completed.",
        "capture": capture_info,
        "packet_count": len(packets),
        "connection_count": len(connections),
        "connections": connections,

        # DNS and hostname identification
        "dns": dns_result,
        "website_identification": website_identification,
        "separation": separation_result,

        # Certificate and PKI metadata
        "certificates": certificate_result,

                # TLS handshake analysis
        "tls_analysis": tls_analysis,

        # Security and ML analysis
        "window_seconds": DEFAULT_WINDOW_SECONDS,
        "findings": findings,
        "aggregation": aggregation,
"windows": window_results,
"ml_flows": ml_flows,
"ml": ml_result,
"ml_status": ml_status,
"ml_errors": ml_errors,
    }
