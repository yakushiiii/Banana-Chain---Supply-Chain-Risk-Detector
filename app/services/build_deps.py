from __future__ import annotations

import json
import shlex
from pathlib import Path

from pydantic import BaseModel, Field


class LinkedPackage(BaseModel):
    package: str
    version: str
    arch: str
    library_path: str


class CapturedBuildDeps(BaseModel):
    linked_packages: list[LinkedPackage] = Field(default_factory=list)
    compile_libraries: list[str] = Field(default_factory=list)
    compile_includes: list[str] = Field(default_factory=list)


# Runs inside the builder container right after a successful build.
# Outputs tab-separated lines: <package>\t<version>\t<arch>\t<so_path>
IN_CONTAINER_CAPTURE_CMD = r"""
: > .banana-linked-libs.tsv
tmp_sos=$(mktemp)
find /workspace -maxdepth 5 -type f \( -executable -o -name '*.so*' \) 2>/dev/null | while IFS= read -r bin; do
  readelf -h "$bin" >/dev/null 2>&1 || continue
  ldd "$bin" 2>/dev/null | awk '/=> \// {print $3}' >> "$tmp_sos"
done
sort -u "$tmp_sos" | while IFS= read -r so; do
  pkg=$(dpkg -S "$so" 2>/dev/null | head -n 1 | cut -d: -f1)
  if [ -z "$pkg" ]; then
    pkg=$(dpkg -S "/usr$so" 2>/dev/null | head -n 1 | cut -d: -f1)
  fi
  if [ -n "$pkg" ]; then
    meta=$(dpkg-query -W -f='${Package}\t${Version}\t${Architecture}' "$pkg" 2>/dev/null)
    if [ -n "$meta" ]; then
      printf '%s\t%s\n' "$meta" "$so" >> .banana-linked-libs.tsv
    fi
  fi
done
rm -f "$tmp_sos"
"""


def parse_linked_libs(tsv_path: Path) -> list[LinkedPackage]:
    if not tsv_path.is_file():
        return []

    seen: set[tuple[str, str]] = set()
    packages: list[LinkedPackage] = []

    for line in tsv_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        pkg, version, arch, so_path = parts
        key = (pkg, version)
        if key in seen:
            continue
        seen.add(key)
        packages.append(
            LinkedPackage(
                package=pkg,
                version=version,
                arch=arch,
                library_path=so_path,
            )
        )
    return packages


def parse_compile_commands(cc_path: Path) -> tuple[list[str], list[str]]:
    if not cc_path.is_file():
        return [], []

    try:
        entries = json.loads(cc_path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return [], []

    libs: list[str] = []
    includes: list[str] = []
    seen_libs: set[str] = set()
    seen_inc: set[str] = set()

    for entry in entries:
        args = entry.get("arguments")
        if not args and isinstance(entry.get("command"), str):
            args = shlex.split(entry["command"])
        if not isinstance(args, list):
            continue

        i = 0
        while i < len(args):
            tok = str(args[i])
            if tok == "-l" and i + 1 < len(args):
                lib = str(args[i + 1])
                if lib not in seen_libs:
                    seen_libs.add(lib)
                    libs.append(lib)
                i += 2
                continue
            if tok.startswith("-l") and len(tok) > 2:
                lib = tok[2:]
                if lib not in seen_libs:
                    seen_libs.add(lib)
                    libs.append(lib)
            elif tok == "-I" and i + 1 < len(args):
                inc = str(args[i + 1])
                if _is_external_include(inc) and inc not in seen_inc:
                    seen_inc.add(inc)
                    includes.append(inc)
                i += 2
                continue
            elif tok.startswith("-I") and len(tok) > 2:
                inc = tok[2:]
                if _is_external_include(inc) and inc not in seen_inc:
                    seen_inc.add(inc)
                    includes.append(inc)
            i += 1

    return libs, includes


def _is_external_include(path: str) -> bool:
    return (
        path.startswith("/")
        or ".." in Path(path).parts
        or any(v in path for v in ("third_party", "vendor", "deps", "external"))
    )


def collect_build_deps(workspace: Path) -> CapturedBuildDeps:
    linked = parse_linked_libs(workspace / ".banana-linked-libs.tsv")
    libs, includes = parse_compile_commands(workspace / ".banana-compile-commands.json")
    return CapturedBuildDeps(
        linked_packages=linked,
        compile_libraries=libs,
        compile_includes=includes,
    )