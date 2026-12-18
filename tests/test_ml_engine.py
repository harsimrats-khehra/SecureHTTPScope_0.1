import pytest

from analyzer import ml_engine


@pytest.fixture(autouse=True)
def isolated_baseline(tmp_path, monkeypatch):
    path = tmp_path / "baseline.joblib"
    monkeypatch.setattr(ml_engine, "BASELINE_PATH", path)
    return path


def flows(count):
    return [
        {"flow": f"f{i}", "packets": i + 1, "bytes": 100 * (i + 1)}
        for i in range(count)
    ]


def test_fewer_than_five_flows_is_insufficient():
    result = ml_engine.analyze(flows(4))
    assert result["status"] == "insufficient_data"
    assert result["flow_count"] == 4


def test_exploratory_mode_is_reproducible():
    first = ml_engine.analyze(flows(30))
    assert first["mode"] == "exploratory_within_capture"
    assert first == ml_engine.analyze(flows(30))


def test_trained_baseline_is_used():
    ml_engine.train_baseline([{"flows": flows(20)}])
    assert ml_engine.analyze(flows(6))["mode"] == "trained_baseline"


def test_corrupt_baseline_falls_back(isolated_baseline):
    isolated_baseline.write_bytes(b"not a model")
    result = ml_engine.analyze(flows(6))
    assert result["mode"] == "exploratory_within_capture"
    assert "could not be loaded" in result["note"]
