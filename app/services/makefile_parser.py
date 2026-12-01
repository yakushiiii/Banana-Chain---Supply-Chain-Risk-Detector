import re, pkgconfig

ASSIGN = re.compile(r"^\s*([A-Za-z0-9_.]+)\s*(\+=|::=|:=|\?=|=)\s*(.*)$")
VAR_REF = re.compile(r"\$\(([A-Za-z0-9_.]+)\)|\$\{([A-Za-z0-9_.]+)\}")
PKG_CONFIG = re.compile(r"pkg-config\s+([^)`]*)")
EXTENSIONS = [".a", ".so", ".so.1.2", ".dylib"]
COMPILERS = {"gcc", "g++", "cc", "c++", "clang", "clang++", "ld"}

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
        elif m.group(2) == "?=":
            if m.group(1) not in variables:
                variables[m.group(1)] = m.group(3)
    return variables

def expand(text, variables):
    def replace(m):
        var_to_replace = m.group(1) or m.group(2)
        return variables.get(var_to_replace, "")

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
                if not item.startswith("-"):
                    pkgs.append((index, item))        
    return pkgs

def lib_name_from_file(filename):
    if filename.startswith("lib"):
        filename = filename[3:]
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
                    if piece.startswith("-l") and piece[2:]:
                        libraries.append((index, piece[2:]))
            elif word == "-I" and i + 1 < len(words):
                path = words[i + 1]
            elif word.startswith("-I"):
                path = word[2:]

            if name:
                libraries.append((index, name))
            if path:
                include_paths.append((index, path))

    return libraries, include_paths