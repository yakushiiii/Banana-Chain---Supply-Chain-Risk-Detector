import re
from pathlib import Path

from app.schemas import Component, ComponentProperty
from app.services.makefile_parser import expand, lib_name_from_file, SYSTEM_LIBS, find_flags, add_finding 

COMMENTS = re.compile(r"#.*?\n")

def strip_comments(text):
    


def add_cmake_findings(components, item.markerfile_path, text):

def parse_cmakelists(workspace_path, detection):
    components = {}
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

        add_cmake_findings(components, item.markerfile_path, text)
    
    return list(components.values())