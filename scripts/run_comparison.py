"""Run Banana Chain's pipeline (Syft, then Grype) on the comparison repos.

Prints one markdown table row per repo, in the same column order as the
results table in docs/comparison.md. Run from the project root:

    python scripts/run_comparison.py              # the 4 fixture repos
    python scripts/run_comparison.py --real       # fixtures + pinned flask and gin
    python scripts/run_comparison.py --runs 1     # quicker, one timing per repo

Needs syft and grype on PATH, and `grype db update` run once beforehand.
Trivy and OSV-Scanner are run by hand (see docs/comparison.md).
"""

import argparse
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import run_grype, run_syft

FIXTURES = ROOT / "tests" / "fixtures" / "repos"
FIXTURE_NAMES = ["js-app", "py-app", "go-app", "empty-repo"]

# name -> (git url, tag, commit). Keep in sync with docs/comparison.md.
REAL_REPOS = {
    "flask": (
        "https://github.com/pallets/flask.git",
        "3.1.3",
        "22d924701a6ae2e4cd01e9a15bbaf3946094af65",
    ),
    "gin": (
        "https://github.com/gin-gonic/gin.git",
        "v1.12.0",
        "73726dc606796a025971fe451f0aa6f1b9b847f6",
    ),
}

SEVERITIES = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]


def count_components(sbom: dict) -> int:
    # Syft leaves out "components" entirely for an empty repo.
    return len(sbom.get("components", []))


def count_severities(findings: list[dict]) -> dict:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        sev = f.get("severity")
        counts[sev if sev in counts else "Unknown"] += 1
    return counts


def run_pipeline(path: Path, runs: int = 3) -> dict:
    """Scan one folder. Time is the median wall-clock of `runs` full scans."""
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        sbom = run_syft.generate_sbom(path)
        findings = run_grype.scan_sbom(sbom)
        times.append(time.perf_counter() - start)
    return {
        "components": count_components(sbom),
        "vulns": len(findings),
        "severities": count_severities(findings),
        "seconds": statistics.median(times),
        "packages_with_vulns": sorted({f["name"] for f in findings if f.get("name")}),
    }


def fetch_real_repo(name: str, dest: Path) -> Path:
    """Clone a pinned tag and check we got the expected commit."""
    url, tag, commit = REAL_REPOS[name]
    target = dest / name
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", "--branch", tag, url, str(target)],
        check=True,
    )
    sha = subprocess.run(
        ["git", "-C", str(target), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    if sha != commit:
        raise RuntimeError(f"{name}: expected commit {commit}, got {sha}")
    return target


def format_row(name: str, result: dict) -> str:
    sev = result["severities"]
    sev_text = " / ".join(str(sev[s]) for s in SEVERITIES)
    return (
        f"| {name} | Banana Chain | {result['components']} | {result['vulns']} "
        f"| {sev_text} | {result['seconds']:.1f} | |"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--real", action="store_true", help="also scan pinned flask and gin")
    parser.add_argument("--runs", type=int, default=3, help="timed runs per repo (median is reported)")
    args = parser.parse_args(argv)

    print("| Repo | Tool | Components | Vulns | Crit / High / Med / Low / Neg / Unk | Time (s) | Setup notes |")
    print("|---|---|---|---|---|---|---|")

    for name in FIXTURE_NAMES:
        print(format_row(name, run_pipeline(FIXTURES / name, args.runs)))

    if args.real:
        with tempfile.TemporaryDirectory() as tmp:
            for name in REAL_REPOS:
                path = fetch_real_repo(name, Path(tmp))
                print(format_row(name, run_pipeline(path, args.runs)))
    return 0


if __name__ == "__main__":
    sys.exit(main())