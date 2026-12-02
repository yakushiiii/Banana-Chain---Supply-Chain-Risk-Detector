---
id: US-6-T-6
story: US-6
sprint: 3
assignee: Sofia Yakushi
estimate_hours: 10
---

# Map C/C++ libraries to package IDs

## Description
Serves User Story 6 (Upload and scan C/C++ projects / Issue #65), however task was put into backlog. Now completing task in Sprint 4. C/C++ dependencies found by build analysis are plain library names (e.g. `ssl`, `z`, `OpenSSL::SSL`), which can't be checked for vulnerabilities on their own. This task maps those names to the project they belong to and adds a package URL (purl) and CPEs, so vulnerability databases such as NVD can match them. It works on any list of `Component`s, so it covers output from the Makefile parser (US-6-T-3, #79), the CMake parser (#62) and build-time capture (#64).

The mapping table is generated from a hand-curated candidate list that is verified against the NVD CPE API, and a scheduled GitHub Actions workflow keeps it up to date through reviewed pull requests.

Deduplicating components that map to the same project and merging them into the SBOM are out of scope (#66).

## Specs

### Candidate list and generator
- `scripts/cpe_candidates.py` defines `CANDIDATES`: for each project, a list of NVD `(vendor, product)` pairs and a list of lowercase aliases (link names, pkg-config names and CMake names), e.g.:
  - `openssl` → `openssl:openssl`, aliases `ssl`, `crypto`, `libssl`, `libcrypto`, `openssl::ssl`, `openssl::crypto`
  - `zlib` → `zlib:zlib`, aliases `z`, `libz`, `zlib::zlib`
  - `sdl2` → `libsdl:sdl` and `libsdl:simple_directmedia_layer`, aliases `sdl2`, `sdl`, `sdl2main`, `sdl2::sdl2`
- A project can have several CPE pairs when NVD lists it under more than one name.
- No alias belongs to more than one project. Shared link names go to the most common project (e.g. `ssl` and `crypto` → OpenSSL; LibreSSL and BoringSSL only get their own names).
- `scripts/build_cpe_table.py` checks every `(vendor, product)` pair against the NVD CPE API (`cpeMatchString`), writes the confirmed ones to `app/data/c_library_cpes.json`, and prints pairs it could not confirm.
- The script reads an optional NVD API key from the `NVD_API_KEY` environment variable and stays within NVD's rate limits. The key is never committed.
- The script is run manually or by the scheduled workflow, never during scans.

### Mapping
- `app/services/package_ids.py` loads `app/data/c_library_cpes.json` once and builds an alias index.
- `map_package_ids(components) -> list[Component]` maps each component by name:
  - names are normalized before lookup: lowercased, version suffixes removed (`openssl@3` → `openssl`), and tried with and without a `lib` prefix
  - for a match: `purl` is set to `pkg:generic/<project>` (with `@<version>` when known), one `cpe` property is added per CPE pair (`cpe:2.3:a:<vendor>:<product>:<version or *>:*:*:*:*:*:*:*`), and a `project` property is added
  - components that already have a `purl` (e.g. `pkg:deb` purls from build capture) are not changed
  - unknown libraries get an `unmapped` property and their name is logged
- `MakefileAnalyzer.analyze` returns `map_package_ids(parse_makefiles(...))`, so mapped components flow into the scan's `build_components`.

### Scheduled refresh
- `.github/workflows/update-cpe-table.yml` reruns the generator every 6 months and on demand (`workflow_dispatch`), using the `NVD_API_KEY` repository secret.
- If the generated table changes, the workflow opens a pull request instead of committing to `main`, so new mappings are reviewed before they are used.

### Tests
- Automated tests in `tests/test_package_ids.py` with test names matching the acceptance criteria. Tests use the committed JSON and never call the network.

## Requirements
- No new runtime dependencies (`requests` is only used by the generator script).
- No network calls during scans.
- The NVD API key is only stored in local environment variables or GitHub Actions secrets.
- The NVD CPE Dictionary is credited as the source of the mapping data.

## Known limitations
- Components without a version get `*` as the CPE version, which matches every known vulnerability for that library. Exact matches need versions from build-time capture (#64).
- Libraries not in the candidate list are left unmapped.
- Several library names can map to the same project (e.g. `ssl` and `crypto` → OpenSSL); merging them is left to #66.
- `-lssl` / `-lcrypto` from LibreSSL or BoringSSL builds are reported as OpenSSL.

## Acceptance criteria
1. `-lssl`, `-lcrypto` and pkg-config `openssl` all map to OpenSSL with the same CPEs.
2. `-lz` and `ZLIB::ZLIB` both map to zlib.
3. A component with version `3.0.2` gets a purl ending in `@3.0.2` and CPEs with `3.0.2`; a component without a version gets `*`.
4. A project with several NVD names (e.g. SDL2) gets one `cpe` property per name.
5. A component that already has a purl keeps it unchanged.
6. An unknown library (e.g. `mycustomlib`) gets no purl or CPE, is marked `unmapped`, and its name is logged.
7. Lookup is case-insensitive and handles `lib` prefixes and version suffixes.
8. Every CPE in `app/data/c_library_cpes.json` follows the CPE 2.3 format, and no alias belongs to more than one project.
9. The Makefile analyzer returns components with purls and CPEs attached.
10. The generator script reports `(vendor, product)` pairs that NVD does not confirm, and the workflow opens a pull request only when the table changes. (Checked by running them, not by pytest)

## Future work
- Store unmapped library names (with how often they are seen) and have the scheduled workflow try to map the most common ones, adding exact matches to a separate generated table that never overrides the curated list.
- Generate fallback mappings from the vcpkg port registry, verified against the NVD CPE API.
- Map to distro-specific purls (e.g. `pkg:deb`) when the operating system is known, using the Debian security tracker's CPE list.t the NVD CPE API.
- Map to distro-specific purls (e.g. `pkg:deb`) when the operating system is known, using the Debian security tracker's CPE list.
