from pathlib import Path

import pytest

from app.services import sandbox_builder
from app.services.build_deps import (
    CapturedBuildDeps,
    LinkedPackage,
    normalize_build_deps,
    parse_compile_commands,
    parse_linked_libs,
)
from app.services.sandbox_builder import BuildLimits, run_sandboxed_build


def test_parse_compile_commands_extracts_external_libs_and_includes(tmp_path: Path):
    cc = tmp_path / ".banana-compile-commands.json"
    cc.write_text(
        """[
          {
            "directory": "/workspace",
            "arguments": [
              "gcc", "-I/workspace/include", "-I/usr/include/openssl",
              "-I", "third_party/zlib", "-lssl", "-l", "crypto", "main.c"
            ]
          }
        ]""",
        encoding="utf-8",
    )

    libs, includes = parse_compile_commands(cc)
    assert libs == ["ssl", "crypto"]
    assert includes == ["/usr/include/openssl", "third_party/zlib"]


def test_parse_linked_libs_deduplicates(tmp_path: Path):
    tsv = tmp_path / ".banana-linked-libs.tsv"
    tsv.write_text(
        "libssl3\t3.0.22-1~deb12u2\tamd64\t/lib/x86_64-linux-gnu/libssl.so.3\n"
        "libssl3\t3.0.22-1~deb12u2\tamd64\t/lib/x86_64-linux-gnu/libcrypto.so.3\n",
        encoding="utf-8",
    )

    pkgs = parse_linked_libs(tsv)
    assert len(pkgs) == 1
    assert pkgs[0].package == "libssl3"


def test_normalize_build_deps_creates_valid_components():
    deps = CapturedBuildDeps(
        linked_packages=[
            LinkedPackage(
                package="libssl3",
                version="3.0.22-1~deb12u2",
                arch="amd64",
                library_path="/lib/x86_64-linux-gnu/libssl.so.3",
            )
        ],
        compile_libraries=["libssl3", "z"],
    )

    comps = normalize_build_deps(deps)
    assert len(comps) == 2
    assert comps[0].purl == "pkg:deb/debian/libssl3@3.0.22-1~deb12u2?arch=amd64"
    assert comps[0].confidence.value == "observed"
    assert comps[1].name == "z"
    assert comps[1].confidence.value == "inferred"


def test_sandbox_build_missing_build_file(tmp_path: Path):
    res = run_sandboxed_build(tmp_path)
    assert res.succeeded is False
    assert res.build_system == "none"
    assert res.captured_deps is None


def test_sandbox_build_success_and_capture(tmp_path: Path):
    (tmp_path / "main.c").write_text(
        "#include <openssl/ssl.h>\nint main(void) { return SSL_library_init(); }\n",
        encoding="utf-8",
    )
    (tmp_path / "Makefile").write_text(
        "all:\n\tgcc main.c -lssl -lcrypto -o app\n",
        encoding="utf-8",
    )

    res = run_sandboxed_build(tmp_path, BuildLimits(timeout_seconds=60))
    assert res.succeeded is True
    assert res.captured_deps is not None

    pkg_names = {p.package for p in res.captured_deps.linked_packages}
    assert "libssl3" in pkg_names
    assert "libc6" in pkg_names

    comps = normalize_build_deps(res.captured_deps)
    by_name = {c.name: c for c in comps}
    assert by_name["libssl3"].purl.startswith("pkg:deb/debian/libssl3@")
    assert by_name["libssl3"].confidence.value == "observed"
    assert "libc6" in by_name


def test_sandbox_build_timeout_enforced(tmp_path: Path):
    (tmp_path / "Makefile").write_text("all:\n\tsleep 30\n", encoding="utf-8")

    res = run_sandboxed_build(tmp_path, BuildLimits(timeout_seconds=5))
    assert res.succeeded is False
    assert res.timed_out is True
    assert res.captured_deps is None

@pytest.mark.parametrize(
    "host_platform,uid,gid,expected",
    [
        ("linux", 1000, 1000, ["--user=1000:1000", "--env=HOME=/tmp"]),
        ("linux", 0, 0, []),
        ("linux", 1000, 0, []),
        ("win32", 1000, 1000, []),
    ],
)
def test_sandbox_user_args(monkeypatch, host_platform, uid, gid, expected):
    monkeypatch.setattr(sandbox_builder, "platform", host_platform)
    monkeypatch.setattr(
        sandbox_builder.os, "geteuid", lambda: uid, raising=False
    )
    monkeypatch.setattr(
        sandbox_builder.os, "getegid", lambda: gid, raising=False
    )

    assert sandbox_builder._sandbox_user_args() == expected
