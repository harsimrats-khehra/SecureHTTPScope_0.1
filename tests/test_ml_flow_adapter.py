import pytest

from analyzer.ml_engine import FEATURES
from analyzer.ml_flow_adapter import build_ml_flows


def packet(**extra):
    return {"ip.src": "10.0.0.1", "ip.dst": "10.0.0.2", **extra}


def test_tcp_and_udp_streams_with_same_number_stay_separate():
    flows = build_ml_flows([
        packet(**{"tcp.stream": "0"}),
        packet(**{"udp.stream": "0"}),
    ])
    assert len(flows) == 2


def test_single_packet_flow_has_zero_rates_and_all_features():
    flow = build_ml_flows([packet(**{"frame.len": "bad"})])[0]
    assert set(FEATURES) <= set(flow)
    assert flow["packets_per_second"] == 0.0
    assert flow["avg_packet_size"] == 0.0


def test_packets_without_addresses_are_skipped():
    assert build_ml_flows([{"frame.len": "60"}]) == []


def test_non_list_input_is_rejected():
    with pytest.raises(TypeError):
        build_ml_flows(None)
