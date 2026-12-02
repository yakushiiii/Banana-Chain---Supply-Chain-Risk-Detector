---
id: US-6-T-8
story: US-6
sprint: 4
assignee: Sofia Yakushi
estimate_hours: 6
---

# C/C++ test repos

## Description
Serves User Story 6 (Upload and scan C/C++ projects / Issue #67). The C/C++ analysis (build detection US-6-T-1, the Makefile parser US-6-T-3, package-ID mapping US-6-T-6, the CMake parser #62 and the sandboxed build) had no fixed sample projects to test against or demo with. This task adds small C/C++ repos with known dependencies, documents what Banana Chain should find in each one, and adds tests that check those results.

Syft finds 0 components in all of these repos, since C/C++ projects have no manifest or lockfile. That is the gap the C/C++ build analysis fills.

## Specs

### Fixture repos
Added under `tests/fixtures/repos/`, next to the existing `js-app`, `py-app`, `go-app` and `empty-repo`:
- `c-make-app`: Makefile linking `-lssl -lcrypto -lz`, plus libxml2 through `$(shell pkg-config ...)`. `main.c` calls one function from each library so linking actually needs them. `-L/usr/local/lib` is included to check that library search paths are not reported.
- `cpp-cmake-app`: `CMakeLists.txt` with `find_package(OpenSSL REQUIRED)`, `find_package(ZLIB REQUIRED)` and `target_link_libraries(app PRIVATE OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB)`. No `FetchContent`, because the sandbox build has no network.
- `c-edge-cases`: a vendored library in `third_party/mycustomlib/` that the Makefile builds into `libmycustomlib.a`, linked with `-lmycustomlib -lm -lpthread` (system libraries on a continuation line), with `-I`/`-L` pointing into `third_party/`.
- `cpp-no-deps`: Makefile using variables (`CXX`, `CXXFLAGS`, `OBJECTS`) and automatic variables (`$@`, `$^`) but linking no libraries.
- `c-no-build`: C source files only, with no Makefile or CMakeLists.

### Documentation
- `tests/fixtures/README.md` lists each repo, how it was made and its expected results, in the same format as the existing fixtures.

### Tests
- `tests/test_c_fixtures.py` runs `detect_build` and `MakefileAnalyzer` on each repo and checks the results against the README. Tests never compile anything or call the network.
- The CMake test is skipped until the CMake parser (#62) is merged.

### Build output
- `.gitignore` ignores C/C++ build output inside the fixtures (`build/`, `_build/`, `*.o`, `*.a`, `main`, `app`) so binaries are never committed. Also fixes `./vscode/` → `.vscode/`.

## Requirements
- Only source files are committed (`Makefile`, `CMakeLists.txt`, `.c`, `.cpp`, `.h`), with no binaries or build folders.
- `c-edge-cases` and `cpp-no-deps` build with plain `make`. `c-make-app` and `cpp-cmake-app` build in the `banana-builder-c` image, which has the OpenSSL, zlib and libxml2 development packages.
- No new runtime dependencies.

## Known limitations
- `c-make-app` and `cpp-cmake-app` do not build in the scan's `banana-builder` image until the OpenSSL, zlib and libxml2 development packages are added to `docker/builder/Dockerfile`.
- `c-edge-cases` uses `mycustomlib`, which does not exist outside the repo, on purpose, to test unmapped libraries.

## Acceptance criteria
1. Build detection finds `make` for `c-make-app`, `c-edge-cases` and `cpp-no-deps`, `cmake` for `cpp-cmake-app`, and no build system (but C/C++ sources) for `c-no-build`.
2. The Makefile analyzer finds `ssl`, `crypto` and `z` from link flags and `libxml-2.0` from `pkg-config` in `c-make-app`.
3. Those libraries get purls and CPEs for OpenSSL, zlib and libxml2.
4. `-Wall`, `-g` and `-L` paths are not reported as dependencies.
5. In `c-edge-cases`, `mycustomlib` is marked `unmapped` with no purl or CPE, and has evidence from both its `-l` flag and its vendored `-I` path.
6. `-lm` and `-lpthread` are flagged as system libraries and mapped to glibc, including when they are on a continuation line.
7. `cpp-no-deps` and `c-no-build` produce no build components, and scanning them does not fail.
8. The README documents every repo and its expected results.
9. No build output is committed, and `.gitignore` keeps it out.

## Future work
- Enable the CMake fixture test once #62 is merged.
- Add a test that compiles the fixtures in the builder image once it has the needed development packages.
- Add a repo with a known-vulnerable pinned C/C++ library version for end-to-end vulnerability matching once #66 merges build components into the SBOM.