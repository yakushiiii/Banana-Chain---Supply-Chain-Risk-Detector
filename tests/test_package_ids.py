import json
import logging
import re
from uuid import uuid4

import pytest

from app.schemas import BuildDetection, BuildSystem, Component, Confidence, ScanContext
from app.services import package_ids
from app.services.analyzers import MakefileAnalyzer
from app.services.package_ids import TABLE_PATH, load_table, map_package_ids, normalize

# test table and helpers

TEST_TABLE = {
    "openssl": {
        "cpes": [{"vendor": "openssl", "product": "openssl"}],
        "aliases": ["openssl", "ssl", "crypto", "libssl", "libcrypto", "openssl::ssl", "openssl::crypto"],
    },
    "zlib": {
        "cpes": [{"vendor": "zlib", "product": "zlib"}],
        "aliases": ["zlib", "z", "zlib::zlib"],
    },
    "sdl2": {
        "cpes": [{"vendor": "libsdl", "product": "sdl"}, {"vendor": "libsdl", "product": "simple_directmedia_layer"}],
        "aliases": ["sdl2", "sdl2main", "sdl2::sdl2"],
    },
    "libxml2": {
        "cpes": [{"vendor": "xmlsoft", "product": "libxml2"}],
        "aliases": ["libxml2"],          # deliberately no "xml2", so the lib-prefix flip is tested
    },
    "libpng": {
        "cpes": [{"vendor": "libpng", "product": "libpng"}],
        "aliases": ["libpng"],           # deliberately no "libpng16", so digit stripping is tested
    },
}

CPE_23 = re.compile(r"^cpe:2\.3:a:[^:]+:[^:]+:[^:]+(:\*){7}$")


@pytest.fixture(autouse=True)
def use_test_table(monkeypatch):
    """Point the mapper at TEST_TABLE so these tests don't depend on the generated JSON."""
    index = {
        alias: (project, entry["cpes"])
        for project, entry in TEST_TABLE.items()
        for alias in entry["aliases"]
    }
    monkeypatch.setattr(package_ids, "ALIAS_INDEX", index)


def comp(name, version=None, purl=None):
    return Component(name=name, type="library", source="makefile",
                     confidence=Confidence.INFERRED, version=version, purl=purl)


def values(component, prop_name):
    return [p.value for p in component.properties if p.name == prop_name]


def mapped(name, version=None):
    return map_package_ids([comp(name, version)])[0]


# acceptance criteria 

def test_us_6_t_6_criterion_1_openssl_aliases_share_project():
    """Criterion 1: -lssl, -lcrypto and pkg-config openssl all map to OpenSSL with the same CPEs."""
    results = [mapped("ssl"), mapped("crypto"), mapped("openssl")]
    assert {c.purl for c in results} == {"pkg:generic/openssl"}
    assert {tuple(values(c, "cpe")) for c in results} == {("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",)}
    assert all(values(c, "project") == ["openssl"] for c in results)


def test_us_6_t_6_criterion_2_zlib_link_and_cmake_names():
    """Criterion 2: -lz and ZLIB::ZLIB both map to zlib."""
    assert mapped("z").purl == "pkg:generic/zlib"
    assert mapped("ZLIB::ZLIB").purl == "pkg:generic/zlib"


def test_us_6_t_6_criterion_3_version_in_purl_and_cpe():
    """Criterion 3: versions go into the purl and CPE; no version means * in the CPE."""
    versioned = mapped("ssl", version="3.0.2")
    assert versioned.purl == "pkg:generic/openssl@3.0.2"
    assert values(versioned, "cpe") == ["cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"]

    unversioned = mapped("ssl")
    assert unversioned.purl == "pkg:generic/openssl"
    assert values(unversioned, "cpe") == ["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"]


def test_us_6_t_6_criterion_4_one_cpe_per_nvd_name():
    """Criterion 4: A project with several NVD names gets one cpe property per name."""
    assert values(mapped("sdl2"), "cpe") == [
        "cpe:2.3:a:libsdl:sdl:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:libsdl:simple_directmedia_layer:*:*:*:*:*:*:*:*",
    ]


def test_us_6_t_6_criterion_5_existing_purl_unchanged():
    """Criterion 5: A component that already has a purl keeps it and gets no new properties."""
    original = comp("libssl3", purl="pkg:deb/debian/libssl3@3.0.2")
    result = map_package_ids([original])[0]
    assert result.purl == "pkg:deb/debian/libssl3@3.0.2"
    assert result.properties == []


def test_us_6_t_6_criterion_6_unknown_library_is_unmapped_and_logged(caplog):
    """Criterion 6: An unknown library gets no purl or CPE, is marked unmapped, and is logged."""
    caplog.set_level(logging.INFO, logger=package_ids.__name__)
    result = mapped("mycustomlib")
    assert result.purl is None
    assert values(result, "cpe") == []
    assert values(result, "unmapped") == ["true"]
    assert "mycustomlib" in caplog.text


@pytest.mark.parametrize("name, project", [
    ("OPENSSL", "openssl"),        # case-insensitive
    ("OpenSSL::SSL", "openssl"),   # CMake target, mixed case
    ("openssl@3", "openssl"),      # Homebrew-style suffix
    ("libssl", "openssl"),         # lib prefix kept
    ("xml2", "libxml2"),           # lib prefix added
    ("libpng16", "libpng"),        # trailing digits stripped
])
def test_us_6_t_6_criterion_7_normalized_lookup(name, project):
    """Criterion 7: Lookup is case-insensitive and handles lib prefixes and version suffixes."""
    assert values(mapped(name), "project") == [project]


def test_us_6_t_6_criterion_8_generated_table_is_valid():
    """Criterion 8: Every CPE in the committed table is valid CPE 2.3, and no alias is in two projects."""
    table = json.loads(TABLE_PATH.read_text())
    assert table, "CPE table is empty"

    seen = {}
    for project, entry in table.items():
        assert entry["cpes"], f"{project} has no CPEs"
        for cpe in entry["cpes"]:
            assert CPE_23.match(f"cpe:2.3:a:{cpe['vendor']}:{cpe['product']}:*:*:*:*:*:*:*:*"), (project, cpe)
        for alias in entry["aliases"]:
            assert alias == alias.lower(), f"alias not lowercase: {alias}"
            assert alias not in seen, f"alias {alias!r} is in both {seen.get(alias)} and {project}"
            seen[alias] = project


def test_us_6_t_6_criterion_9_makefile_analyzer_adds_ids(tmp_path):
    """Criterion 9: The Makefile analyzer returns components with purls and CPEs attached."""
    (tmp_path / "Makefile").write_text("LIBS = -lssl -lz -lmycustomlib\n")
    detection = BuildDetection(detected=[BuildSystem(build_system="make", markerfile_path="Makefile")])
    ctx = ScanContext(scan_id=uuid4(), workspace_path=tmp_path, build_system=detection)

    found = {c.name: c for c in MakefileAnalyzer().analyze(ctx)}
    assert found["ssl"].purl == "pkg:generic/openssl"
    assert found["z"].purl == "pkg:generic/zlib"
    assert values(found["mycustomlib"], "unmapped") == ["true"]


# unit tests

@pytest.mark.parametrize("name, must_contain", [
    ("OpenSSL@3", "openssl"),
    ("xml2", "libxml2"),
    ("libpng16", "libpng"),
    ("gtk+-3.0", "gtk+"),
    ("  SSL ", "ssl"),
])
def test_normalize_produces_expected_key(name, must_contain):
    assert must_contain in normalize(name)


def test_normalize_tries_exact_name_first_and_has_no_duplicates():
    keys = normalize("ssl")
    assert keys[0] == "ssl"
    assert len(keys) == len(set(keys))


def test_every_cpe_produced_is_valid():
    for name in ["ssl", "z", "sdl2"]:
        for cpe in values(mapped(name, version="1.0"), "cpe") + values(mapped(name), "cpe"):
            assert CPE_23.match(cpe), cpe


def test_missing_table_file_gives_empty_table(tmp_path):
    assert load_table(tmp_path / "nope.json") == {}