"""Map C/C++ library names to package URLs and CPEs.

Uses app/data/c_library_cpes.json, generated from the NVD CPE Dictionary
by scripts/build_cpe_table.py. No network calls.
"""
import json
import logging
import re
from pathlib import Path

from app.schemas import ComponentProperty

logger = logging.getLogger(__name__)

TABLE_PATH = Path(__file__).resolve().parent.parent / "data" / "c_library_cpes.json"
VERSION_SUFFIX = re.compile(r"-\d+(\.\d+)*$")
TRAILING_DIGITS = re.compile(r"\d+$")


def load_table(path=TABLE_PATH):
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        logger.warning("CPE table missing or invalid: %s", path)
        return {}


TABLE = load_table()

# alias -> (project, list of {"vendor", "product"})
ALIAS_INDEX = {
    alias: (project, entry["cpes"])
    for project, entry in TABLE.items()
    for alias in entry["aliases"]
}

def normalize(name):
    lower = name.lower().strip()
    without_suffix = lower.split("@")[0].strip()
    no_version_suffix = re.sub(VERSION_SUFFIX, "", without_suffix).strip()
    no_trailing_digits = re.sub(TRAILING_DIGITS, "", no_version_suffix).strip()
    if(lower.startswith("lib")):
        flipped = lower[3:].strip()
    else:
        flipped = ("lib" + lower).strip()

    possible_names = [lower, without_suffix, no_version_suffix, no_trailing_digits, flipped]
    return list(dict.fromkeys(possible_names))

def map_package_ids(components):
    for component in components:
        if component.purl:
            continue

        match = None
        for key in normalize(component.name):
            if key in ALIAS_INDEX:
                match = ALIAS_INDEX[key]
                break

        if match is None:
            component.properties.append(ComponentProperty(name="unmapped", value="true"))
            logger.info("Unmapped C/C++ library: %s", component.name)
            continue

        project, cpes = match
        component.purl = f"pkg:generic/{project}"
        if component.version:
            component.purl += f"@{component.version}"
        version = component.version or "*"
        for cpe in cpes:
            component.properties.append(ComponentProperty(
                name="cpe",
                value=f"cpe:2.3:a:{cpe['vendor']}:{cpe['product']}:{version}:*:*:*:*:*:*:*",
            ))
        component.properties.append(ComponentProperty(name="project", value=project))

    return components