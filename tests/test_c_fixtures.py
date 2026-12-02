"""Checks that the C/C++ fixture repos in tests/fixtures/repos give the expected
build detection and Makefile analysis results (issue #67).

Expected results are documented in tests/fixtures/README.md.
"""

from pathlib import Path
from uuid import uuid4

import pytest

from app.schemas import ScanContext
from app.services.analyzers import CMakeAnalyzer, MakefileAnalyzer
from app.services.build_detect import detect_build

REPOS = Path(__file__).parent / "fixtures" / "repos"


def analyze(repo):
    """Run build detection and the Makefile analyzer on a fixture repo."""
    path = REPOS / repo
    detection = detect_build(path)
    ctx = ScanContext(scan_id=uuid4(), workspace_path=path, build_system=detection)
    return detection, {c.name: c for c in MakefileAnalyzer().analyze(ctx)}


def values(component, name):
    return [p.value for p in component.properties if p.name == name]


@pytest.mark.parametrize(
    ("repo", "primary"),
    [
        ("c-make-app", "make"),
        ("cpp-cmake-app", "cmake"),
        ("c-edge-cases", "make"),
        ("cpp-no-deps", "make"),
        ("c-no-build", None),
    ],
)
def test_build_system_is_detected(repo, primary):
    detection, _ = analyze(repo)
    assert detection.primary == primary
    assert detection.has_c_cpp_sources


def test_c_make_app_finds_link_flags_and_pkg_config():
    _, found = analyze("c-make-app")
    assert set(found) == {"ssl", "crypto", "z", "libxml-2.0"}
    assert values(found["libxml-2.0"], "evidence") == ["pkg-config"]
    for name in ("ssl", "crypto", "z"):
        assert values(found[name], "evidence") == ["link-flag"]


@pytest.mark.parametrize(
    ("name", "project", "cpe"),
    [
        ("ssl", "openssl", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"),
        ("crypto", "openssl", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"),
        ("z", "zlib", "cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*"),
        ("libxml-2.0", "libxml2", "cpe:2.3:a:xmlsoft:libxml2:*:*:*:*:*:*:*:*"),
    ],
)
def test_c_make_app_libraries_get_package_ids(name, project, cpe):
    _, found = analyze("c-make-app")
    component = found[name]
    assert component.purl == f"pkg:generic/{project}"
    assert values(component, "project") == [project]
    assert cpe in values(component, "cpe")


def test_c_make_app_ignores_compiler_and_library_path_flags():
    _, found = analyze("c-make-app")
    for flag in ("Wall", "g", "usr", "local", "lib"):
        assert flag not in found


def test_c_edge_cases_unknown_library_is_unmapped():
    _, found = analyze("c-edge-cases")
    component = found["mycustomlib"]
    assert component.purl is None
    assert values(component, "cpe") == []
    assert values(component, "unmapped") == ["true"]


def test_c_edge_cases_vendored_include_path_is_reported():
    """third_party/ paths count as external, so the -I flag adds evidence to mycustomlib."""
    _, found = analyze("c-edge-cases")
    assert set(values(found["mycustomlib"], "evidence")) == {"link-flag", "include-path"}


@pytest.mark.parametrize("name", ["m", "pthread"])
def test_c_edge_cases_system_libraries_are_flagged(name):
    _, found = analyze("c-edge-cases")
    assert values(found[name], "system") == ["true"]
    assert values(found[name], "project") == ["glibc"]


def test_c_edge_cases_line_continuation_is_followed():
    """-lm and -lpthread are on the continuation line of LDLIBS."""
    _, found = analyze("c-edge-cases")
    assert set(found) == {"mycustomlib", "m", "pthread"}


def test_cpp_no_deps_has_no_dependencies():
    _, found = analyze("cpp-no-deps")
    assert found == {}


def test_c_no_build_does_not_crash():
    detection, found = analyze("c-no-build")
    assert detection.detected == []
    assert found == {}


def test_cmake_app_is_not_read_by_makefile_analyzer():
    _, found = analyze("cpp-cmake-app")
    assert found == {}

def test_cpp_cmake_app_finds_openssl_and_zlib():
    """find_package(OpenSSL/ZLIB) and the OpenSSL::SSL, OpenSSL::Crypto and ZLIB::ZLIB targets map to openssl and zlib."""
    path = REPOS / "cpp-cmake-app"
    ctx = ScanContext(scan_id=uuid4(), workspace_path=path, build_system=detect_build(path))
    found = {c.name: c for c in CMakeAnalyzer().analyze(ctx)}
    assert set(found) == {"OpenSSL", "ZLIB", "OpenSSL::SSL", "OpenSSL::Crypto", "ZLIB::ZLIB"}
    for name in ("OpenSSL", "OpenSSL::SSL", "OpenSSL::Crypto"):
        assert found[name].purl == "pkg:generic/openssl"
    for name in ("ZLIB", "ZLIB::ZLIB"):
        assert found[name].purl == "pkg:generic/zlib"