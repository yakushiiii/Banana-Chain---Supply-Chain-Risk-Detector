from __future__ import annotations

import json
import shlex
from pathlib import Path

from pydantic import BaseModel, Field

from app.schemas.component import Component, ComponentProperty, Confidence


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
ldcache=$(mktemp)
queue=$(mktemp)
next_queue=$(mktemp)
seen_names=$(mktemp)
ldconfig -p > "$ldcache" 2>/dev/null

# Seed queue with direct NEEDED libraries from compiled binaries in /workspace
find /workspace -maxdepth 5 -type f \( -executable -o -name '*.so*' \) 2>/dev/null | while IFS= read -r bin; do
  readelf -d "$bin" 2>/dev/null | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p'
done | sort -u > "$queue"

# Walk transitive NEEDED libraries via system .so files in ldconfig cache
while [ -s "$queue" ]; do
  : > "$next_queue"
  while IFS= read -r libname; do
    grep -Fxq "$libname" "$seen_names" && continue
    printf '%s\n' "$libname" >> "$seen_names"
    so=$(awk -v lib="$libname" '$1 == lib {print $NF; exit}' "$ldcache")
    [ -n "$so" ] || continue
    printf '%s\n' "$so" >> "$tmp_sos"
    readelf -d "$so" 2>/dev/null | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p' >> "$next_queue"
  done < "$queue"
  sort -u "$next_queue" > "$queue"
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
rm -f "$tmp_sos" "$ldcache" "$queue" "$next_queue" "$seen_names"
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

def normalize_build_deps(deps: CapturedBuildDeps) -> list[Component]:
    """Convert captured build dependencies into deduplicated CycloneDX/SBOM Components."""
    components: list[Component] = []
    seen_purls: set[str] = set()
    seen_names: set[str] = set()

    # 1. Linked system packages (exact Debian package + version -> PURL for Grype)
    for pkg in deps.linked_packages:
        purl = f"pkg:deb/debian/{pkg.package}@{pkg.version}?arch={pkg.arch}"
        if purl in seen_purls:
            continue
        seen_purls.add(purl)
        seen_names.add(pkg.package.lower())
        components.append(
            Component(
                name=pkg.package,
                version=pkg.version,
                type="library",
                purl=purl,
                locations=[pkg.library_path],
                source="sandbox-build",
                confidence=Confidence.OBSERVED,
                properties=[
                    ComponentProperty(name="arch", value=pkg.arch),
                    ComponentProperty(name="library_path", value=pkg.library_path),
                ],
            )
        )

    # 2. Compiler -l flags (fallback for static/unmapped libs)
    for lib in deps.compile_libraries:
        if lib.lower() in seen_names:
            continue
        seen_names.add(lib.lower())
        components.append(
            Component(
                name=lib,
                type="library",
                source="sandbox-build",
                confidence=Confidence.INFERRED,
                properties=[ComponentProperty(name="flag", value=f"-l{lib}")],
            )
        )

    return components

def _is_external_include(path: str) -> bool:
    if path == "/workspace" or path.startswith("/workspace/"):
        return False
    return (
        path.startswith("/")
        or ".." in Path(path).parts
        or any(v in path for v in ("third_party", "vendor", "deps", "external"))
    )