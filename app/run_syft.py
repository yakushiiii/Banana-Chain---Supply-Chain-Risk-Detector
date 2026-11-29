import json
import subprocess


def generate_sbom(path, timeout: int = 120):
    result = subprocess.run(
        [
            "syft",
            f"dir:{path}",
            "-o",
            "cyclonedx-json",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
    )

    return json.loads(result.stdout)