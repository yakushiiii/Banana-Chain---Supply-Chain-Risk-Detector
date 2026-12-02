import re
from pathlib import Path

from app.schemas import Component, ComponentProperty, Confidence

ASSIGN = re.compile(r"^\s*([A-Za-z0-9_.]+)\s*(\+=|::=|:=|\?=|=)\s*(.*)$")
VAR_REF = re.compile(r"\$\(([A-Za-z0-9_.]+)\)|\$\{([A-Za-z0-9_.]+)\}")
PKG_CONFIG = re.compile(r"pkg-config\s+([^)`]*)")
COMPILERS = ["gcc", "g++", "cc", "c++", "clang", "clang++", "ld"]
SYSTEM_LIBS = ["c", "m", "pthread", "dl", "rt", "stdc++", "gcc"]
VENDOR_DIRS = ["third_party", "vendor", "deps", "external", "extern", "3rdparty"]
GENERIC_DIRS = ["include", "inc", "src", "lib", "local", "usr", "opt", "homebrew", "x86_64-linux-gnu", "aarch64-linux-gnu"]

def clean_lines(text):
    text_lines = text.splitlines()
    carryover = ""
    start = 1
    lines = []

    for index, line in enumerate(text_lines, start=1):
        if carryover == "":
            start = index
        if line.endswith("\\"): 
            carryover += line[:-1] + " "
        else:
            full = carryover + line
            full = full.split("#", 1)[0]
            if full.strip():
                lines.append((start, full))
            carryover = ""
    # covers edge case where the last line of the Makefile is a backslash
    if carryover:
        full = carryover.split("#", 1)[0]
        if full.strip():
            lines.append((start, full))
    return lines

def collect_variables(lines):
    variables = {}
    for _, text in lines:
        m = ASSIGN.match(text)
        if not m:
            continue
        elif m.group(2) == "=":
            variables[m.group(1)] = m.group(3)
        elif m.group(2) == ":=" or m.group(2) == "::=":
            variables[m.group(1)] = expand(m.group(3), variables)
        elif m.group(2) == "+=":
            variables[m.group(1)] = (variables.get(m.group(1), "") + " " + m.group(3)).strip()
        elif m.group(2) == "?=" and m.group(1) not in variables:
            variables[m.group(1)] = m.group(3)
    return variables

def expand(text, variables):
    def replace(m):
        var_to_replace = m.group(1) or m.group(2)
        return variables.get(var_to_replace, m.group(0))

    for _ in range(10):
        new = VAR_REF.sub(replace, text)
        if new == text:
            break
        text = new
    return text

def expanded_lines(text):
    lines = clean_lines(text)
    variables = collect_variables(lines)
    return[(number, expand(line, variables)) for number, line in lines]

def find_pkg_configs(expanded_lines):
    pkgs = []
    for index, text in expanded_lines:
        for call in PKG_CONFIG.findall(text):
            for item in call.split():
                if not item.startswith("-") and "$" not in item:
                    pkgs.append((index, item))        
    return pkgs

def lib_name_from_file(filename):
    filename = filename.removeprefix("lib")
    for ext in (".so", ".a", ".dylib"):
        filename = filename.split(ext)[0]
    return filename

def find_flags(lines):
    libraries = []
    include_paths = []

    for index, text in lines:
        words = text.split()
        if text.startswith("\t") and not any(
            word.split("/")[-1] in COMPILERS for word in words 
        ):
            continue
        for i in range(len(words)):
            word = words[i]
            name = None
            path = None
            if word == "-l" and i + 1 < len(words):
                name = words[i + 1]
            elif word.startswith("-l:"):
                name = lib_name_from_file(word[3:])
            elif word.startswith("-l"):
                name = word[2:]
            elif word.startswith("-Wl,"):
                for piece in word.split(","):
                    if piece.startswith("-l") and piece[2:] and "$" not in piece:
                        libraries.append((index, piece[2:]))
            elif word == "-I" and i + 1 < len(words):
                path = words[i + 1]
            elif word.startswith("-I"):
                path = word[2:]

            if name and "$" not in name:
                libraries.append((index, name))
            if path and "$" not in path:
                include_paths.append((index, path))

    return libraries, include_paths

# this is an educated guess as to which ones are external. there is not way to know completely for sure
def is_external(path):
    if path.startswith("/"):
        return True

    parts = Path(path).parts
    return any(part in VENDOR_DIRS for part in parts) or ".." in parts

def name_from_path(path):
    parts = Path(path).parts
    for part in reversed(parts):
        if (
            part not in GENERIC_DIRS
            and part not in VENDOR_DIRS
            and part not in ("/", ".", "..")
            and not part[0].isdigit()
        ):
            return part
    return None

def add_finding(components, name, location, evidence, system=False, source="makefile", confidence=Confidence.INFERRED, version=None):
    if name in components:
        existing = components[name]
        if location not in existing.locations:
            existing.locations.append(location)
        if not any(p.name == "evidence" and p.value == evidence for p in existing.properties):
            existing.properties.append(ComponentProperty(name="evidence", value=evidence))
    else:
        components[name] = Component(name=name, type="library", version=version, locations=[location], source=source, confidence=confidence, properties=[ComponentProperty(name="evidence", value=evidence)])

    if system:
        component = components[name]
        if not any(p.name == "system" for p in component.properties):
            component.properties.append(ComponentProperty(name="system", value="true"))

def add_makefile_findings(components, makefile_path, libraries, include_paths, packages):
    for index, name in libraries:
        add_finding(components, name, f"{makefile_path}:{index}", "link-flag", system=name in SYSTEM_LIBS)

    for index, package in packages:
        add_finding(components, package, f"{makefile_path}:{index}", "pkg-config")

    for index, path in include_paths:
        if not is_external(path):
            continue

        name = name_from_path(path)
        if name is None:
            continue
        add_finding(components, name, f"{makefile_path}:{index}", "include-path")

def parse_makefiles(workspace_path, detection):
    components = {}
    for item in detection.detected:
        if item.build_system != "make":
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

        lines = expanded_lines(text)
        libraries, include_paths = find_flags(lines)
        packages = find_pkg_configs(lines)
        add_makefile_findings(components, item.markerfile_path, libraries, include_paths, packages)
    
    return list(components.values())