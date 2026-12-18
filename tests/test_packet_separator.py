
import os
import subprocess

from analyzer.packet_separator import (
    _frame_ranges,
    _safe_filename,
    separate_packets,
)


def test_safe_filename_removes_invalid_characters():
    assert _safe_filename("example.com") == "example.com"
    assert _safe_filename("example/site.com") == "example_site.com"
    assert _safe_filename("..") == "unknown"


def test_frame_ranges_groups_consecutive_numbers():
    result = _frame_ranges(["1", "2", "3", "5", "7", "8"])

    assert result == ["1-3", "5", "7-8"]


def test_frame_ranges_removes_duplicates_and_invalid_values():
    result = _frame_ranges(["1", "2", "2", "abc", "0", "-1", "4"])

    assert result == ["1-2", "4"]


def test_frame_ranges_handles_empty_input():
    assert _frame_ranges([]) == []
    assert _frame_ranges(["abc", "0", "-1"]) == []


def test_separate_packets_rejects_missing_capture(tmp_path):
    result = separate_packets(
        str(tmp_path / "missing.pcapng"),
        {"success": True, "connections": []},
        str(tmp_path / "output"),
    )

    assert result["success"] is False
    assert "Capture file not found" in result["message"]


def test_separate_packets_rejects_invalid_identification(tmp_path):
    capture_file = tmp_path / "input.pcapng"
    capture_file.write_bytes(b"test")

    result = separate_packets(
        str(capture_file),
        {"success": False},
        str(tmp_path / "output"),
    )

    assert result["success"] is False
    assert result["message"] == "Invalid website identification result."


def test_separate_packets_exports_hostname_capture(tmp_path, monkeypatch):
    capture_file = tmp_path / "input.pcapng"
    capture_file.write_bytes(b"test")

    fake_editcap = tmp_path / "editcap.exe"
    fake_editcap.write_bytes(b"fake")

    monkeypatch.setattr(
        "analyzer.packet_separator.resolve_editcap_path",
        lambda: str(fake_editcap),
    )

    def fake_run(command, **kwargs):
        output_path = command[3]
        with open(output_path, "wb") as output:
            output.write(b"fake pcapng")

        return subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""
        )

    monkeypatch.setattr(
        "analyzer.packet_separator.subprocess.run",
        fake_run,
    )

    identification_result = {
        "success": True,
        "connections": [
            {
                "hostname": "example.com",
                "confidence": "identified",
                "frame_numbers": ["1", "2", "3"],
            }
        ],
        "unassigned_frame_numbers": [],
    }

    output_directory = tmp_path / "output"

    result = separate_packets(
        str(capture_file),
        identification_result,
        str(output_directory),
    )

    assert result["success"] is True
    assert len(result["files"]) == 1
    assert result["files"][0]["name"] == "example.com"
    assert result["files"][0]["packet_count"] == 3
    assert os.path.isfile(
        output_directory / "example.com.pcapng"
    )


def test_separate_packets_preserves_unknown_and_unassigned(tmp_path, monkeypatch):
    capture_file = tmp_path / "input.pcapng"
    capture_file.write_bytes(b"test")

    fake_editcap = tmp_path / "editcap.exe"
    fake_editcap.write_bytes(b"fake")

    monkeypatch.setattr(
        "analyzer.packet_separator.resolve_editcap_path",
        lambda: str(fake_editcap),
    )

    def fake_run(command, **kwargs):
        with open(command[3], "wb") as output:
            output.write(b"fake pcapng")

        return subprocess.CompletedProcess(
            command, 0, stdout="", stderr=""
        )

    monkeypatch.setattr(
        "analyzer.packet_separator.subprocess.run",
        fake_run,
    )

    identification_result = {
        "success": True,
        "connections": [
            {
                "hostname": None,
                "confidence": "unknown",
                "frame_numbers": ["4", "5"],
            }
        ],
        "unassigned_frame_numbers": ["6", "7"],
    }

    result = separate_packets(
        str(capture_file),
        identification_result,
        str(tmp_path / "output"),
    )

    filenames = {
        os.path.basename(item["path"])
        for item in result["files"]
    }

    assert result["success"] is True
    assert filenames == {
        "unknown.pcapng",
        "unassigned.pcapng",
    }
