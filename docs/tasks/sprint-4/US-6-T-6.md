---
id: US-6-T-6
story: US-6
sprint: 3
assignee: Sofia Yakushi
estimate_hours: 8
---

# Map C/C++ libraries to package IDs

## Description
Serves User Story 6 (Upload and scan C/C++ projects / Issue #65). C/C++ dependencies found by build analysis are plain library names (e.g. `ssl`, `z`, `OpenSSL::SSL`), which can't be checked for vulnerabilities on their own. This task maps those names to the project they belong to and adds a package URL (purl) and a CPE, so vulnerability databases such as NVD can match them. It works on any list of `Component`s, so it covers output from the Makefile parser (US-6-T-3, #79), the CMake parser (#62) and build-time capture (#64).

Deduplicating components that map to the same project and merging them into the SBOM are out of scope (#66).

Task was put into backlog from Sprint 3. Now completing task in Sprint 4.

## Specs
- `app/services/package_ids.py` provides `map_package_ids(components) -> list[Component]`.
- A lookup table maps every common alias of a library to one project, with the vendor and product names NVD uses for its CPE, e.g.:
  - `ssl`, `crypto`, `openssl`, `OpenSSL::SSL` → OpenSSL
  - `z`, `zlib`, `ZLIB::ZLIB` → zlib
  - `xml2`, `libxml2`, `libxml-2.0`, `LibXml2` → libxml2
  - plus curl, libpng, sqlite3, pcre/pcre2, expat, bzip2, xz/lzma, libffi, ncurses, readline, glib, libevent, libuv, jansson, boost, eigen
- Names are normalized before lookup: lowercased, version suffixes removed (`openssl@3` → `openssl`, `gtk+-3.0` → `gtk+`), and tried with and without a `lib` prefix.
- For a match:
  - `purl` is set to `pkg:generic/<project>`, with `@<version>` when the component has a version
  - a `cpe` property is added: `cpe:2.3:a:<vendor>:<product>:<version or *>:*:*:*:*:*:*:*`
  - a `project` property is added with the canonical project name
- Components that already have a `purl` (e.g. `pkg:deb` purls from build capture) are not overwritten.
- Unknown libraries get an `unmapped` property and no purl or CPE.
- System libraries (`c`, `m`, `pthread`, `dl`, `rt`) map to glibc.
- `MakefileAnalyzer.analyze` returns `map_package_ids(parse_makefiles(...))`, so mapped components flow into the scan's `build_components`.
- Automated tests in `tests/test_package_ids.py` with test names matching the acceptance criteria.

## Requirements
- No new runtime dependencies.
- No network calls; the mapping is a local lookup table.
- CPE vendor and product names are checked against the NVD CPE dictionary.

## Known limitations
- Components without a version get `*` as the CPE version, which matches every known vulnerability for that library. Exact matches need versions from build-time capture (#64).
- Libraries not in the lookup table are left unmapped.
- Several library names can map to the same project (e.g. `ssl` and `crypto` → OpenSSL); merging them is left to #66.

## Acceptance criteria
1. `-lssl`, `-lcrypto` and pkg-config `openssl` all map to OpenSSL with the same CPE vendor and product.
2. `-lz` and `ZLIB::ZLIB` both map to zlib.
3. A component with version `3.0.2` gets a purl ending in `@3.0.2` and a CPE with `3.0.2`; a component without a version gets `*` in the CPE.
4. A component that already has a purl keeps it unchanged.
5. An unknown library (e.g. `mycustomlib`) gets no purl or CPE and is marked `unmapped`.
6. Lookup is case-insensitive and handles `lib` prefixes and version suffixes.
7. Every CPE in the lookup table follows the CPE 2.3 format.
8. The Makefile analyzer returns components with purls and CPEs attached.

## Future work
- Expand the lookup table with more libraries.
- Map to distro-specific purls (e.g. `pkg:deb`) when the operating system is known.
- Fall back to the NVD CPE API for libraries not in the table.