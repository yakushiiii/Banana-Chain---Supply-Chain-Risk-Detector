"""Checks the Syft vs Banana Chain comparison: scripts/compare_sboms.py and
docs/syft-comparison.md. Task US-103-T-2.
"""

import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import compare_sboms
import run_comparison

DOC = ROOT / "docs" / "syft-comparison.md"
ALL_REPOS = [*run_comparison.FIXTURE_NAMES, *run_comparison.REAL_REPOS]

needs_syft = pytest.mark.skipif(not shutil.which("syft"), reason="syft not installed")


def _lib(name, version, purl):
    return {"type": "library", "name": name, "version": version, "purl": purl}


def test_us_103_t_2_summarize_counts_libraries_and_files():
    comps = [_lib("a", "1", "pkg:a@1"), {"type": "file", "name": "/x"}, {"type": "application", "name": "b"}]
    assert compare_sboms.summarize(comps) == {"total": 3, "libraries": 2, "files": 1}
    assert compare_sboms.summarize([]) == {"total": 0, "libraries": 0, "files": 0}


def test_us_103_t_2_compare_drops_components_that_share_a_purl():
    sbom = {"components": [
        _lib("actions/checkout", "v6", "pkg:github/actions/checkout@v6"),
        _lib("actions/checkout", "v6", "pkg:github/actions/checkout@v6"),
        _lib("requests", "2.0", "pkg:pypi/requests@2.0"),
    ]}
    result = compare_sboms.compare_sbom(sbom)
    assert result["syft"]["total"] == 3
    assert result["app"]["total"] == 2
    assert result["dropped"] == [("actions/checkout", "v6")]


def test_us_103_t_2_compare_keeps_components_without_a_purl():
    sbom = {"components": [
        {"type": "file", "name": "/a/uv.lock"},
        {"type": "file", "name": "/a/uv.lock"},
    ]}
    result = compare_sboms.compare_sbom(sbom)
    assert result["app"]["total"] == 2
    assert result["dropped"] == []


@needs_syft
def test_us_103_t_2_py_app_matches_between_syft_and_banana_chain():
    result = compare_sboms.compare_repo(run_comparison.FIXTURES / "py-app")
    assert result["dropped"] == []
    assert result["syft"] == result["app"]
    assert result["app_syft_total"] == result["syft"]["total"]
    assert result["syft"]["total"] > 0


@needs_syft
def test_us_103_t_2_empty_repo_has_no_components_on_either_side():
    result = compare_sboms.compare_repo(run_comparison.FIXTURES / "empty-repo")
    assert result["syft"]["total"] == 0
    assert result["app"]["total"] == 0


@needs_syft
def test_us_103_t_2_script_prints_a_row_for_every_fixture(capsys):
    assert compare_sboms.main([]) == 0
    out = capsys.readouterr().out
    for name in run_comparison.FIXTURE_NAMES:
        assert f"| {name} |" in out


def test_us_103_t_2_doc_has_counts_for_all_repos():
    text = DOC.read_text(encoding="utf-8")
    for name in ALL_REPOS:
        # a table row for the repo with a Syft count and a Banana Chain count
        assert re.search(rf"^\| {name}[^|]* \| \d+ \([^)]*\) \| \d+ \([^)]*\) \|", text, re.MULTILINE), name


def test_us_103_t_2_doc_explains_the_differences():
    text = DOC.read_text(encoding="utf-8")
    section = text.split("## Differences", 1)[1].split("\n## ", 1)[0].lower()
    assert "flask" in section
    assert "gin" in section
    assert "purl" in section


def test_us_103_t_2_doc_has_added_value_note():
    text = DOC.read_text(encoding="utf-8")
    note = text.split("## What Banana Chain adds", 1)[1].split("\n## ", 1)[0].lower()
    assert "vulnerab" in note
    assert "severity" in note
    assert "no cli" in note