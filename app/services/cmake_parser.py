import re
from pathlib import Path

from app.schemas import ComponentProperty, Confidence
from app.services.makefile_parser import (
    SYSTEM_LIBS,
    add_finding,
    expand,
    find_flags,
    lib_name_from_file,
)

COMMAND = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")
ARG = re.compile(r'"([^"]*)"|([^\s()"]+)')
VERSION = re.compile(r"v?(\d+(\.\d+)*)")
CMAKE_HELPERS = {"PkgConfig"}
PKG_KEYWORDS = {"REQUIRED", "QUIET", "IMPORTED_TARGET", "GLOBAL", "NO_CMAKE_PATH", "NO_CMAKE_ENVIRONMENT_PATH"}
LINK_KEYWORDS = {
    "PRIVATE", "PUBLIC", "INTERFACE", "LINK_PRIVATE", "LINK_PUBLIC",
    "LINK_INTERFACE_LIBRARIES", "debug", "optimized", "general",
}

def as_version(text):
    match = VERSION.fullmatch(text)
    return match.group(1) if match else None


def value_after(args, keyword):
    if keyword in args:
        index = args.index(keyword)
        if index + 1 < len(args):
            return args[index + 1]
    return None


def add_property(component, name, value):
    if not any(p.name == name and p.value == value for p in component.properties):
        component.properties.append(ComponentProperty(name=name, value=value))


def link_names(item):
    if item.startswith(("-l", "-Wl,")):
        return [name for _, name in find_flags([(0, item)])[0]]
    if item.startswith("-"):
        return []
    if "/" in item or item.endswith((".so", ".a", ".dylib")) or ".so." in item:
        return [lib_name_from_file(item.rsplit("/", 1)[-1])]
    return [item]

def strip_comments(text):
    cleaned = []
    for line in text.splitlines():
        in_quote = False
        for i, char in enumerate(line):
            if char == '"':
                in_quote = not in_quote
            elif char == "#" and not in_quote:
                line = line[:i]
                break
        cleaned.append(line)
    return "\n".join(cleaned)

def commands(text):
    cleaned_lines = []
    no_comments = strip_comments(text)
    pos = 0

    while True:
        match = COMMAND.search(no_comments, pos)
        if match is None:
            break
        depth = 1
        i = match.end()

        while i < len(no_comments) and depth > 0:
            if no_comments[i] == "(":
                depth += 1
            elif no_comments[i] == ")":
                depth -= 1
            i += 1

        if depth == 0:
            body = no_comments[match.end():i - 1]
        else:
            body = no_comments[match.end():i]

        args = [quoted or plain for quoted, plain in ARG.findall(body)]
        line_number = no_comments.count("\n", 0, match.start()) + 1
        cleaned_lines.append((match.group(1).lower(), args, line_number))
        pos = i

    return cleaned_lines
    
def collect_variables(cmds):
    variables = {}
    for name, args, _ in cmds:
        if name == "set" and args:
            variables[args[0]] = " ".join(args[1:])
    return variables

def expand_args(args, variables):
    expanded = []
    for arg in args:
        value = expand(arg, variables)
        if "${" in value or "$<" in value:
            continue
        expanded.extend(value.split())
    return expanded

def internal_targets(cmds):
    targets = set()
    for name, args, _ in cmds:
        if name in ("add_library", "add_executable") and args:
            if "IMPORTED" in args:
                continue
            targets.add(args[0])
    return targets

def add_cmake_findings(components, path, text, targets=None):
    command_lines = commands(text)
    variables = collect_variables(command_lines)

    if targets is None:
        targets = internal_targets(command_lines)

    for name, args, line in command_lines:
        expanded = expand_args(args, variables)
        if not expanded:
            continue
        location = f"{path}:{line}"

        if name == "find_package":
            package = expanded[0]
            if package in CMAKE_HELPERS:
                continue
            add_finding(components, package, location, "find_package",
                        source="cmake", confidence=Confidence.DECLARED)
            if len(expanded) > 1:
                min_version = as_version(expanded[1])
                if min_version:
                    add_property(components[package], "min_version", min_version)

        elif name in ("pkg_check_modules", "pkg_search_module"):
            for module in expanded[1:]:
                if module in PKG_KEYWORDS:
                    continue
                module = re.split(r"[<>=]", module)[0]
                if module:
                    add_finding(components, module, location, "pkg-config",
                                source="cmake", confidence=Confidence.DECLARED)

        elif name == "target_link_libraries":
            for item in expanded[1:]:
                if item in LINK_KEYWORDS or item in targets:
                    continue
                for library in link_names(item):
                    if library and library not in targets:
                        add_finding(components, library, location, "link-target",
                                    system=library in SYSTEM_LIBS, source="cmake")

        elif name in ("fetchcontent_declare", "externalproject_add"):
            dependency = expanded[0]
            evidence = "fetchcontent" if name == "fetchcontent_declare" else "externalproject"
            tag = value_after(expanded, "GIT_TAG")
            version = as_version(tag) if tag else None
            add_finding(components, dependency, location, evidence,
                        source="cmake", confidence=Confidence.DECLARED, version=version)
            url = value_after(expanded, "GIT_REPOSITORY") or value_after(expanded, "URL")
            if url:
                add_property(components[dependency], "url", url)



def parse_cmakelists(workspace_path, detection):
    components = {}
    files = []

    for item in detection.detected:
        if item.build_system != "cmake":
            continue

        full_path = Path(workspace_path) / item.markerfile_path
        if full_path.is_symlink():
            continue

        try:
            real = full_path.resolve()
            if not real.is_relative_to(Path(workspace_path).resolve()):
                continue
            if full_path.stat().st_size > 5_000_000:
                continue
            text = full_path.read_text(errors="replace")
        except OSError:
            continue

        files.append((item.markerfile_path, text))  

    targets = set()
    for _, text in files:
        targets |= internal_targets(commands(text))

    for path, text in files:
        add_cmake_findings(components, path, text, targets)
    
    return list(components.values())