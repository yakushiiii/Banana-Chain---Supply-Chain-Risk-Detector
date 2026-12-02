from pathlib import Path
from uuid import uuid4

from app.schemas import BuildDetection, BuildSystem, ScanContext
from app.services.analyzers import ANALYZERS, CMakeAnalyzer
from app.services.cmake_parser import (
    add_cmake_findings,
    collect_variables,
    commands,
    expand_args,
    internal_targets,
    parse_cmakelists,
    strip_comments,
)


def find(text, path="CMakeLists.txt"):
    """Run add_cmake_findings on one file's text and return components by name."""
    components = {}
    add_cmake_findings(components, path, text)
    return components


def props(component, name):
    return [p.value for p in component.properties if p.name == name]


def detection_for(*paths):
    return BuildDetection(detected=[BuildSystem(build_system="cmake", markerfile_path=p) for p in paths])


def write(root, files):
    for name, text in files.items():
        path = Path(root) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


# Comments and commands

def test_us_6_t_2_criterion_1_comments_removed_and_line_count_kept():
    text = "# top\nfind_package(ZLIB)  # zlib\nfind_package(PNG)"
    result = strip_comments(text)
    assert result.count("\n") == text.count("\n")
    assert "#" not in result
    assert "find_package(ZLIB)" in result


def test_us_6_t_2_criterion_1_hash_in_quotes_kept():
    assert strip_comments('message("Build #1")') == 'message("Build #1")'


def test_us_6_t_2_criterion_2_multiline_uppercase_and_quoted_commands():
    text = 'FIND_PACKAGE(OpenSSL REQUIRED)\ntarget_link_libraries(app\n  PRIVATE "ZLIB::ZLIB"\n)\n'
    assert commands(text) == [
        ("find_package", ["OpenSSL", "REQUIRED"], 1),
        ("target_link_libraries", ["app", "PRIVATE", "ZLIB::ZLIB"], 2),
    ]


def test_us_6_t_2_criterion_2_commented_out_calls_ignored():
    text = "# find_package(OldLib)\nfind_package(ZLIB)  # zlib\n"
    assert commands(text) == [("find_package", ["ZLIB"], 2)]


def test_us_6_t_2_criterion_2_unclosed_paren_does_not_crash():
    assert commands("find_package(ZLIB") == [("find_package", ["ZLIB"], 1)]


# Variables

def test_us_6_t_2_criterion_3_variables_expanded():
    variables = collect_variables(commands("set(LIBS OpenSSL::SSL OpenSSL::Crypto)\n"))
    assert expand_args(["app", "${LIBS}"], variables) == ["app", "OpenSSL::SSL", "OpenSSL::Crypto"]


def test_us_6_t_2_criterion_3_unresolved_and_generator_expressions_skipped():
    assert expand_args(["${UNKNOWN}", "$<TARGET_FILE:app>", "ZLIB::ZLIB"], {}) == ["ZLIB::ZLIB"]


# Internal targets

def test_us_6_t_2_criterion_4_internal_targets_collected():
    text = "add_library(utils src/utils.c)\nadd_executable(app src/main.c)\nadd_library(OpenSSL::SSL UNKNOWN IMPORTED)\n"
    assert internal_targets(commands(text)) == {"utils", "app"}


def test_us_6_t_2_criterion_4_internal_targets_not_reported():
    found = find("add_library(utils u.c)\nadd_executable(app main.c)\ntarget_link_libraries(app PRIVATE utils ZLIB::ZLIB)\n")
    assert set(found) == {"ZLIB::ZLIB"}


# find_package

def test_us_6_t_2_criterion_5_find_package_with_min_version():
    found = find("find_package(OpenSSL 3.0 REQUIRED)\nfind_package(ZLIB)\n")
    assert set(found) == {"OpenSSL", "ZLIB"}
    openssl = found["OpenSSL"]
    assert openssl.version is None
    assert props(openssl, "min_version") == ["3.0"]
    assert props(openssl, "evidence") == ["find_package"]
    assert openssl.confidence.value == "declared"
    assert openssl.source == "cmake"
    assert openssl.locations == ["CMakeLists.txt:1"]


def test_us_6_t_2_criterion_5_find_package_ignores_keywords_and_helpers():
    found = find("find_package(PkgConfig)\nfind_package(Boost 1.80 COMPONENTS system filesystem)\n")
    assert set(found) == {"Boost"}
    assert props(found["Boost"], "min_version") == ["1.80"]


# pkg-config

def test_us_6_t_2_criterion_6_pkg_check_modules():
    found = find("pkg_check_modules(XML REQUIRED IMPORTED_TARGET libxml-2.0>=2.9 glib-2.0)\n")
    assert set(found) == {"libxml-2.0", "glib-2.0"}
    assert props(found["libxml-2.0"], "evidence") == ["pkg-config"]


# target_link_libraries

def test_us_6_t_2_criterion_7_target_link_libraries():
    found = find(
        "set(CRYPTO OpenSSL::SSL OpenSSL::Crypto)\n"
        "add_executable(app main.c)\n"
        "target_link_libraries(app PRIVATE ${CRYPTO} ZLIB::ZLIB m -lpthread "
        "/usr/lib/libfoo.so.1 -Wl,--as-needed $<TARGET_FILE:x>)\n"
    )
    assert set(found) == {"OpenSSL::SSL", "OpenSSL::Crypto", "ZLIB::ZLIB", "m", "pthread", "foo"}
    assert props(found["m"], "system") == ["true"]
    assert props(found["pthread"], "system") == ["true"]
    assert props(found["ZLIB::ZLIB"], "evidence") == ["link-target"]
    assert found["ZLIB::ZLIB"].confidence.value == "inferred"


# FetchContent / ExternalProject

def test_us_6_t_2_criterion_8_fetchcontent_version_and_url():
    found = find(
        "FetchContent_Declare(fmt GIT_REPOSITORY https://github.com/fmtlib/fmt GIT_TAG v10.2.1)\n"
        "FetchContent_Declare(json GIT_REPOSITORY https://example.com/json GIT_TAG main)\n"
    )
    assert found["fmt"].version == "10.2.1"
    assert props(found["fmt"], "url") == ["https://github.com/fmtlib/fmt"]
    assert props(found["fmt"], "evidence") == ["fetchcontent"]
    assert found["json"].version is None


def test_us_6_t_2_criterion_8_externalproject_url():
    found = find("ExternalProject_Add(curl URL https://curl.se/download/curl-8.5.0.tar.gz)\n")
    assert props(found["curl"], "evidence") == ["externalproject"]
    assert props(found["curl"], "url") == ["https://curl.se/download/curl-8.5.0.tar.gz"]


# Whole project

def test_us_6_t_2_criterion_9_targets_from_other_files_are_skipped(tmp_path):
    write(tmp_path, {
        "CMakeLists.txt": "add_subdirectory(sub)\nadd_executable(app main.c)\ntarget_link_libraries(app PRIVATE helper OpenSSL::SSL)\n",
        "sub/CMakeLists.txt": "add_library(helper h.c)\nfind_package(ZLIB)\n",
    })
    found = {c.name: c for c in parse_cmakelists(tmp_path, detection_for("CMakeLists.txt", "sub/CMakeLists.txt"))}
    assert set(found) == {"OpenSSL::SSL", "ZLIB"}
    assert found["ZLIB"].locations == ["sub/CMakeLists.txt:2"]


def test_us_6_t_2_criterion_9_same_library_in_two_files_is_one_component(tmp_path):
    write(tmp_path, {
        "CMakeLists.txt": "find_package(ZLIB)\n",
        "sub/CMakeLists.txt": "find_package(ZLIB)\n",
    })
    found = parse_cmakelists(tmp_path, detection_for("CMakeLists.txt", "sub/CMakeLists.txt"))
    assert [c.name for c in found] == ["ZLIB"]
    assert found[0].locations == ["CMakeLists.txt:1", "sub/CMakeLists.txt:1"]


def test_us_6_t_2_criterion_10_only_cmake_files_are_read(tmp_path):
    write(tmp_path, {"Makefile": "LIBS = -lssl\n", "CMakeLists.txt": "find_package(ZLIB)\n"})
    detection = BuildDetection(detected=[
        BuildSystem(build_system="make", markerfile_path="Makefile"),
        BuildSystem(build_system="cmake", markerfile_path="CMakeLists.txt"),
    ])
    assert [c.name for c in parse_cmakelists(tmp_path, detection)] == ["ZLIB"]


# Bad input

def test_us_6_t_2_criterion_11_bad_input_does_not_crash(tmp_path):
    write(tmp_path, {"CMakeLists.txt": "find_package()\nfind_package(${UNKNOWN})\nfind_package(ZLIB\n\x00\xff ((("})
    found = parse_cmakelists(tmp_path, detection_for("CMakeLists.txt"))
    assert [c.name for c in found] == ["ZLIB"]


def test_us_6_t_2_criterion_11_missing_huge_and_symlinked_files_skipped(tmp_path):
    (tmp_path / "huge").mkdir()
    (tmp_path / "huge" / "CMakeLists.txt").write_text("find_package(ZLIB)\n" + "#" * 5_000_001)
    outside = tmp_path.parent / "outside_cmake.txt"
    outside.write_text("find_package(Secret)\n")
    (tmp_path / "CMakeLists.txt").symlink_to(outside)
    detection = detection_for("CMakeLists.txt", "huge/CMakeLists.txt", "missing/CMakeLists.txt")
    assert parse_cmakelists(tmp_path, detection) == []

def test_cmake_analyzer_finds_and_maps_libraries(tmp_path):
    (Path(tmp_path) / "CMakeLists.txt").write_text("find_package(ZLIB)\n")
    detection = BuildDetection(detected=[BuildSystem(build_system="cmake", markerfile_path="CMakeLists.txt")])
    ctx = ScanContext(scan_id=uuid4(), workspace_path=tmp_path, build_system=detection)
    [component] = CMakeAnalyzer().analyze(ctx)
    assert component.name == "ZLIB"
    assert component.purl == "pkg:generic/zlib"


def test_cmake_analyzer_is_registered():
    assert any(a.name == "cmake" for a in ANALYZERS)