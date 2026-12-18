
import os
import re
import shutil
import subprocess


DEFAULT_EDITCAP_PATH = r"C:\Program Files\Wireshark\editcap.exe"


def resolve_editcap_path():
    """Find the Editcap executable."""

    configured_path = os.environ.get("EDITCAP_PATH")

    if configured_path:
        detected = shutil.which(configured_path)

        if detected:
            return detected

        if os.path.isfile(configured_path):
            return configured_path

        return None

    detected = shutil.which("editcap")

    if detected:
        return detected

    if os.path.isfile(DEFAULT_EDITCAP_PATH):
        return DEFAULT_EDITCAP_PATH

    return None


def _safe_filename(hostname):
    """Convert a hostname into a safe filename."""

    filename = re.sub(
        r"[^a-zA-Z0-9._-]+",
        "_",
        str(hostname)
    )

    filename = filename.strip("._-")

    return filename or "unknown"


def _frame_ranges(frame_numbers):
    """Convert frame numbers into compact Editcap ranges."""

    numbers = sorted({
        int(number)
        for number in frame_numbers
        if str(number).isdigit() and int(number) > 0
    })

    if not numbers:
        return []

    ranges = []
    start = previous = numbers[0]

    for number in numbers[1:]:
        if number == previous + 1:
            previous = number
            continue

        ranges.append(
            str(start) if start == previous
            else f"{start}-{previous}"
        )

        start = previous = number

    ranges.append(
        str(start) if start == previous
        else f"{start}-{previous}"
    )

    return ranges


def separate_packets(
    capture_file,
    identification_result,
    output_directory="captures"
):
    """
    Export separate PCAPNG files for hostnames and unknown traffic.

    The original capture is never modified.
    """

    if not os.path.isfile(capture_file):
        return {
            "success": False,
            "message": f"Capture file not found: {capture_file}",
            "files": [],
        }

    editcap_path = resolve_editcap_path()

    if not editcap_path:
        return {
            "success": False,
            "message": "Editcap executable not found.",
            "files": [],
        }

    if not identification_result.get("success"):
        return {
            "success": False,
            "message": "Invalid website identification result.",
            "files": [],
        }

    os.makedirs(output_directory, exist_ok=True)

    # Group frame numbers by hostname.
    hostname_frames = {}
    unknown_frames = []

    for connection in identification_result.get("connections", []):

        frame_numbers = connection.get("frame_numbers", [])

        hostname = connection.get("hostname")
        confidence = connection.get("confidence")

        if hostname and confidence in {"identified", "probable"}:
            hostname_frames.setdefault(
                hostname.lower(), set()
            ).update(frame_numbers)

        else:
            unknown_frames.extend(frame_numbers)

    # Preserve packets that could not be assigned to a connection.
    unassigned_frames = identification_result.get(
        "unassigned_frame_numbers", []
    )

    export_groups = []

    for hostname, frame_numbers in hostname_frames.items():
        filename = f"{_safe_filename(hostname)}.pcapng"

        export_groups.append({
            "name": hostname,
            "filename": filename,
            "frame_numbers": frame_numbers,
        })

    if unknown_frames:
        export_groups.append({
            "name": "unknown",
            "filename": "unknown.pcapng",
            "frame_numbers": set(unknown_frames),
        })

    if unassigned_frames:
        export_groups.append({
            "name": "unassigned",
            "filename": "unassigned.pcapng",
            "frame_numbers": set(unassigned_frames),
        })

    exported_files = []
    errors = []

    for group in export_groups:

        frame_ranges = _frame_ranges(
            group["frame_numbers"]
        )

        if not frame_ranges:
            continue

        output_path = os.path.join(
            output_directory,
            group["filename"]
        )

        command = [
            editcap_path,
            "-r",
            capture_file,
            output_path,
            *frame_ranges,
        ]

        try:
            subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=180,
                check=True,
            )

            exported_files.append({
                "name": group["name"],
                "path": output_path,
                "packet_count": len(group["frame_numbers"]),
            })

        except subprocess.CalledProcessError as error:
            errors.append({
                "name": group["name"],
                "message": error.stderr or str(error),
            })

        except subprocess.TimeoutExpired:
            errors.append({
                "name": group["name"],
                "message": "Editcap timed out.",
            })

    return {
        "success": len(errors) == 0,
        "message": (
            "Packet separation completed."
            if not errors
            else "Packet separation completed with errors."
        ),
        "files": exported_files,
        "errors": errors,
    }
