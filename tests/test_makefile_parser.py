from pathlib import Path

import pytest

from app.schemas import BuildDetection, BuildSystem, Confidence
from app.services.makefile_parser import (
    add_finding,
    clean_lines,
    collect_variables,
    expand,
    expanded_lines,
    find_flags,
    find_pkg_configs,
    is_external,
    lib_name_from_file,
    name_from_path,
    parse_makefiles,
)

# helpers


def make_repo(root, files):
    """files = {"relative/path": "contents"}; str contents are written as text, bytes as raw bytes."""
    for name, content in files.items():
        p = Path(root) / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content)


def detection_for(*makefile_paths, extra=()):
    entries = [BuildSystem(build_system="make", markerfile_path=p) for p in makefile_paths]
    entries += [BuildSystem(build_system=s, markerfile_path=p) for s, p in extra]
    return BuildDetection(detected=entries)


def parse(tmp_path, files, makefiles=("Makefile",)):
    """Write the files, parse the given Makefiles, return {name: Component}."""
    make_repo(tmp_path, files)
    return {c.name: c for c in parse_makefiles(tmp_path, detection_for(*makefiles))}


def props(component):
    return {(p.name, p.value) for p in component.properties}


def names_and_flags(text):
    libraries, include_paths = find_flags(expanded_lines(text))
    return [n for _, n in libraries], [p for _, p in include_paths]


# acceptance criteria


def test_us_6_t_3_criterion_1_link_flags(tmp_path):
    """Criterion 1: LDLIBS = -lssl -lcrypto returns ssl and crypto with evidence link-flag."""
    found = parse(tmp_path, {"Makefile": "LDLIBS = -lssl -lcrypto\n"})
    assert set(found) == {"ssl", "crypto"}
    assert ("evidence", "link-flag") in props(found["ssl"])
    assert ("evidence", "link-flag") in props(found["crypto"])


def test_us_6_t_3_criterion_2_variables_and_append(tmp_path):
    """Criterion 2: Flags behind variables are found, including +=."""
    makefile = "LIBS = -lz\nLIBS += -lpng\n\napp: main.c\n\tgcc main.c -o app $(LIBS)\n"
    found = parse(tmp_path, {"Makefile": makefile})
    assert {"z", "png"} <= set(found)


def test_us_6_t_3_criterion_3_line_continuations(tmp_path):
    """Criterion 3: A flag on the line after a backslash is found, at the starting line."""
    found = parse(tmp_path, {"Makefile": "# libs\nLIBS = -lssl \\\n       -lcrypto\n"})
    assert found["crypto"].locations == ["Makefile:2"]


def test_us_6_t_3_criterion_4_include_paths(tmp_path):
    """Criterion 4: External -I paths become components; internal ones don't."""
    makefile = "CFLAGS = -Iinclude -Isrc -I/usr/include/libxml2 -Ithird_party/zlib\n"
    found = parse(tmp_path, {"Makefile": makefile})
    assert set(found) == {"libxml2", "zlib"}
    assert ("evidence", "include-path") in props(found["zlib"])


def test_us_6_t_3_criterion_5_pkg_config(tmp_path):
    """Criterion 5: pkg-config in $(shell ...) and backtick form returns package names, not flags."""
    makefile = (
        "CFLAGS = $(shell pkg-config --cflags --libs openssl libcurl)\n"
        "\n"
        "app: main.c\n"
        "\tgcc main.c `pkg-config --static --libs zlib` -o app\n"
    )
    found = parse(tmp_path, {"Makefile": makefile})
    assert {"openssl", "libcurl", "zlib"} <= set(found)
    assert not any(name.startswith("-") for name in found)
    assert ("evidence", "pkg-config") in props(found["openssl"])


def test_us_6_t_3_criterion_6_colon_and_wl_forms(tmp_path):
    """Criterion 6: -l:libfoo.a and -Wl,-lfoo forms are parsed."""
    makefile = "LIBS = -l:libfoo.a -l:libbar.so.1.2\nLDFLAGS = -Wl,--as-needed,-lz\n"
    found = parse(tmp_path, {"Makefile": makefile})
    assert {"foo", "bar", "z"} <= set(found)


def test_us_6_t_3_criterion_7_system_libraries(tmp_path):
    """Criterion 7: System libraries like m and pthread get a system property."""
    found = parse(tmp_path, {"Makefile": "LIBS = -lm -lpthread -lssl\n"})
    assert ("system", "true") in props(found["m"])
    assert ("system", "true") in props(found["pthread"])
    assert ("system", "true") not in props(found["ssl"])


def test_us_6_t_3_criterion_8_dedupe_across_makefiles(tmp_path):
    """Criterion 8: The same library in two Makefiles is one component with both locations."""
    files = {"Makefile": "LIBS = -lssl\n", "src/Makefile": "\nLIBS = -lssl\n"}
    found = parse(tmp_path, files, makefiles=("Makefile", "src/Makefile"))
    assert list(found) == ["ssl"]
    assert found["ssl"].locations == ["Makefile:1", "src/Makefile:2"]


def test_us_6_t_3_criterion_9_component_fields(tmp_path):
    """Criterion 9: source makefile, confidence inferred, type library, path:line locations."""
    found = parse(tmp_path, {"src/Makefile": "LIBS = -lssl\n"}, makefiles=("src/Makefile",))
    c = found["ssl"]
    assert c.source == "makefile"
    assert c.confidence == Confidence.INFERRED
    assert c.type == "library"
    assert c.locations == ["src/Makefile:1"]
    assert c.version is None and c.purl is None


def test_us_6_t_3_criterion_11_bad_input_does_not_crash(tmp_path):
    """Criterion 11: Empty, missing and non-UTF-8 Makefiles don't raise errors."""
    make_repo(tmp_path, {"Makefile": "", "weird/Makefile": b"LIBS = -lssl \xff\xfe\n"})
    det = detection_for("Makefile", "missing/Makefile", "weird/Makefile")
    found = {c.name for c in parse_makefiles(tmp_path, det)}
    assert found == {"ssl"}   # empty → nothing, missing → skipped, bad bytes → still parsed


def test_us_6_t_3_criterion_12_no_make_entries(tmp_path):
    """Criterion 12: A repo with no Make entries returns an empty list."""
    make_repo(tmp_path, {"CMakeLists.txt": "project(x)\n"})
    det = detection_for(extra=[("cmake", "CMakeLists.txt")])
    assert parse_makefiles(tmp_path, det) == []
    assert parse_makefiles(tmp_path, BuildDetection()) == []


# unit tests: reading and variables

def test_clean_lines_numbers_comments_and_trailing_backslash():
    assert clean_lines("A = 1\n# comment\n\nB = 2") == [(1, "A = 1"), (4, "B = 2")]
    last = clean_lines("CC = gcc\nLIBS = -lssl \\")[-1]
    assert last[0] == 2 and "-lssl" in last[1]
    assert clean_lines("") == []


@pytest.mark.parametrize("text, expected", [
    ("X = a\nX = b", {"X": "b"}),
    ("X ?= a\nX ?= b", {"X": "a"}),
    ("X = a\nX ?= b", {"X": "a"}),
    ("EXTRA += -lm", {"EXTRA": "-lm"}),
    ("app: main.o\n\tgcc main.o", {}),
])
def test_collect_variables(text, expected):
    assert collect_variables(clean_lines(text)) == expected


def test_collect_variables_append_has_spaces():
    v = collect_variables(clean_lines("LIBS = -lssl\nLIBS += -lz"))
    assert v["LIBS"].split() == ["-lssl", "-lz"]


def test_expand():
    v = {"CC": "gcc", "LIBS": "-lssl -lz", "ALL": "$(LIBS) -lm"}
    assert expand("$(CC) x ${CC}", v) == "gcc x gcc"
    assert expand("$(ALL)", v).split() == ["-lssl", "-lz", "-lm"]
    assert expand("a $(NOPE) b", v) == "a $(NOPE) b"
    assert expand("$(shell pkg-config --libs x)", v) == "$(shell pkg-config --libs x)"
    expand("$(A)", {"A": "$(B)", "B": "$(A)"})   # must finish, not loop forever


# unit tests: flags


def test_find_pkg_config_skips_options_and_handles_names():
    lines = expanded_lines("A = $(shell pkg-config --libs gtk+-3.0) $(shell pkg-config --libs  glib-2.0)")
    assert [n for _, n in find_pkg_configs(lines)] == ["gtk+-3.0", "glib-2.0"]
    assert find_pkg_configs(expanded_lines("X = $(shell pkg-config --static --libs)")) == []


@pytest.mark.parametrize("text, libs, paths", [
    ("all:\n\tgcc main.o -o app -lm", ["m"], []),
    ("clean:\n\tls -lah build/", [], []),
    ("count:\n\twc -l src/*.c", [], []),
    ("X = -l", [], []),
    ("CFLAGS = -I", [], []),
    ("LIBS = -l png", ["png"], []),
    ("LDFLAGS = -L/usr/local/lib -lm", ["m"], []),
    ("CFLAGS = -I third_party/zlib -I/usr/include/libxml2", [], ["third_party/zlib", "/usr/include/libxml2"]),
    ("all:\n\t/usr/bin/g++ x.o -lz", ["z"], []),
])
def test_find_flags(text, libs, paths):
    assert names_and_flags(text) == (libs, paths)


@pytest.mark.parametrize("filename, expected", [
    ("libfoo.a", "foo"), ("libbar.so", "bar"), ("libbaz.so.1.2.3", "baz"),
    ("libqux.dylib", "qux"), ("custom.a", "custom"), ("libgdk_pixbuf-2.0.so", "gdk_pixbuf-2.0"),
])
def test_lib_name_from_file(filename, expected):
    assert lib_name_from_file(filename) == expected


# unit tests: paths and components


@pytest.mark.parametrize("path, expected", [
    ("/usr/include/libxml2", True), ("third_party/zlib", True), ("./vendor/sqlite", True),
    ("src/third_party/zlib", True), ("../common/include", True), ("..", True),
    (".", False), ("include", False), ("src/utils", False),
])
def test_is_external(path, expected):
    assert is_external(path) is expected


@pytest.mark.parametrize("path, expected", [
    ("/usr/include/libxml2", "libxml2"), ("deps/json/include", "json"), ("third_party/zlib", "zlib"),
    ("/usr/local/include", None), ("/opt/homebrew/include", None), ("third_party", None),
    ("/opt/homebrew/opt/openssl@3/include", "openssl@3"),
])
def test_name_from_path(path, expected):
    assert name_from_path(path) == expected


def test_add_finding_merges_without_duplicates():
    components = {}
    add_finding(components, "ssl", "Makefile:3", "link-flag")
    add_finding(components, "ssl", "src/Makefile:7", "link-flag")
    add_finding(components, "ssl", "src/Makefile:7", "include-path")
    add_finding(components, "m", "Makefile:9", "link-flag", system=True)
    assert len(components) == 2
    assert components["ssl"].locations == ["Makefile:3", "src/Makefile:7"]
    assert props(components["ssl"]) == {("evidence", "link-flag"), ("evidence", "include-path")}
    assert props(components["m"]) == {("evidence", "link-flag"), ("system", "true")}

def test_undefined_variable_does_not_create_fake_library(tmp_path):
    found = parse(tmp_path, {"Makefile": "CFLAGS = -I$(SRC_DIR)/utils\nLIBS = -l$(LIBNAME) -lssl\n"})
    assert set(found) == {"ssl"}