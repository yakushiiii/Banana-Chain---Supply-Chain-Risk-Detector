"""Compare Syft's own component list with the list Banana Chain keeps.

For each test repo this runs `syft dir:<repo> -o cyclonedx-json` directly (the
"Syft" side), then runs the app's Syft step (`app.run_syft.generate_sbom`) and
applies the app's `unique_components` rule (the "Banana Chain" side). It prints
one markdown row per repo. Run from the project root:

    python scripts/compare_sboms.py            # the 4 fixture repos
    python scripts/compare_sboms.py --real     # fixtures + pinned flask and gin

Needs syft on PATH. Grype is not used here.
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import run_comparison

from app import run_syft
from app.services.assessment import unique_components


def summarize(components: list[dict]) -> dict:
    """Count components by type. Anything that is not a file counts as a library."""
    files = sum(1 for c in components if c.get("type") == "file")
    return {"total": len(components), "libraries": len(components) - files, "files": files}


def compare_sbom(sbom: dict) -> dict:
    """Compare Syft's raw component list with the list the app keeps from it."""
    syft_components = sbom.get("components", [])
    app_components = list(unique_components(sbom))
    kept = {id(c) for c in app_components}
    dropped = sorted(
        (c.get("name", ""), c.get("version", ""))
        for c in syft_components
        if id(c) not in kept
    )
    return {
        "syft": summarize(syft_components),
        "app": summarize(app_components),
        "dropped": dropped,
    }


def run_syft_cli(path: Path) -> dict:
    """Run Syft directly, the same command as in the issue."""
    out = subprocess.run(
        ["syft", f"dir:{path}", "-o", "cyclonedx-json", "-q"],
        capture_output=True, text=True, check=True, encoding="utf-8",
    ).stdout
    return json.loads(out)


def compare_repo(path: Path) -> dict:
    result = compare_sbom(run_syft_cli(path))
    # The app's own Syft step must give the same raw list as Syft run directly.
    result["app_syft_total"] = len(run_syft.generate_sbom(path).get("components", []))
    return result


def format_row(name: str, result: dict) -> str:
    s, a = result["syft"], result["app"]
    return (
        f"| {name} | {s['total']} ({s['libraries']} / {s['files']}) "
        f"| {a['total']} ({a['libraries']} / {a['files']}) | {len(result['dropped'])} |"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--real", action="store_true", help="also scan pinned flask and gin")
    args = parser.parse_args(argv)

    print("| Repo | Syft total (libraries / files) | Banana Chain total (libraries / files) | Dropped duplicates |")
    print("|---|---|---|---|")
    for name in run_comparison.FIXTURE_NAMES:
        print(format_row(name, compare_repo(run_comparison.FIXTURES / name)))
    if args.real:
        with tempfile.TemporaryDirectory() as tmp:
            for name in run_comparison.REAL_REPOS:
                path = run_comparison.fetch_real_repo(name, Path(tmp))
                print(format_row(name, compare_repo(path)))
    return 0


if __name__ == "__main__":
    sys.exit(main())