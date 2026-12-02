"""Build app/data/c_library_cpes.json from the NVD CPE API.

Run manually when the library list changes. Not used during scans.
Source: NVD CPE Dictionary (https://nvd.nist.gov/products/cpe).
"""
import json
import os
import sys
import time
from pathlib import Path

import candidates
import requests

API = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
API_KEY = os.environ.get("NVD_API_KEY")
HEADERS = {"apiKey": API_KEY} if API_KEY else {}
DELAY = 1 if API_KEY else 6    # NVD limits: 50 requests/30s with a key, 5 without
OUTPUT = Path("app/data/c_library_cpes.json")

def exists(vendor, product, attempts=4):
    """True/False if NVD answers; raises after repeated failures (so nothing is silently dropped)."""
    for attempt in range(attempts):
        try:
            r = requests.get(API, params={
                "cpeMatchString": f"cpe:2.3:a:{vendor}:{product}",
                "resultsPerPage": 1,
            }, headers=HEADERS, timeout=60)
            if r.status_code in (403, 429, 500, 502, 503, 504):   # rate limited or server trouble
                raise requests.HTTPError(f"HTTP {r.status_code}")
            r.raise_for_status()
            return r.json()["totalResults"] > 0
        except (requests.Timeout, requests.ConnectionError, requests.HTTPError) as e:
            wait = 10 * (attempt + 1)        # 10s, 20s, 30s
            print(f"  {vendor}:{product}: {e}, retrying in {wait}s")
            time.sleep(wait)
    raise RuntimeError(f"NVD did not answer for {vendor}:{product}")


table, missing, errors = {}, [], []
for project, (pairs, aliases) in candidates.CANDIDATES.items():
    confirmed, unconfirmed = [], []
    for v, p in pairs:
        try:
            (confirmed if exists(v, p) else unconfirmed).append((v, p))
        except RuntimeError as e:
            errors.append(str(e))
        time.sleep(DELAY)
    if confirmed:
        table[project] = {"cpes": [{"vendor": v, "product": p} for v, p in confirmed], "aliases": aliases}
    if unconfirmed:
        missing.append(f"{project}: {', '.join(f'{v}:{p}' for v, p in unconfirmed)}")

print("not found, check by hand:", *missing, sep="\n  ")

if errors:
    print("could not check (NVD errors), table NOT written:", *errors, sep="\n  ")
    sys.exit(1)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
with open(OUTPUT, "w") as f:
    json.dump(table, f, indent=2, sort_keys=True)
print("verified:", len(table))