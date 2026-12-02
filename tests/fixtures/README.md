# Test Fixtures

Small, committed test inputs for the Banana Chain backend. They give the Syft integration, the SBOM validator and (in Sprint 2) vulnerability matching known inputs with known expected results.

**Syft version used for every file here: 1.55.0** (`syft version`). Another Syft version may report different components, so if you upgrade, regenerate everything and update the counts below.

C and C++ projects have no lockfile or manifest, so **Syft finds 0 components in all of them**. Their dependencies only show up in the build files, which is what Banana Chain's build analysis reads (`app/services/build_detect.py`, `makefile_parser.py`, `package_ids.py`). Tests: `tests/test_c_fixtures.py`.

## Layout

```
fixtures/
├── README.md
├── sample-syft-cyclonedx-js-app.json      ← Syft output for repos/js-app
├── sample-syft-cyclonedx-py-app.json      ← Syft output for repos/py-app
├── sample-syft-cyclonedx-go-app.json      ← Syft output for repos/go-app
├── sample-syft-cyclonedx-empty-repo.json  ← Syft output for repos/empty-repo
├── malformed-sbom.json                    ← deliberately invalid SBOM
└── repos/                                 ← tiny projects for Syft to scan
    ├── js-app/      package.json, package-lock.json
    ├── py-app/      requirements.txt
    ├── go-app/      go.mod, go.sum, main.go
    └── empty-repo/  .gitkeep only
    ├── c-make-app/     Makefile, main.c            (OpenSSL, zlib, libxml2)
    ├── cpp-cmake-app/  CMakeLists.txt, main.cpp    (OpenSSL, zlib via CMake)
    ├── c-edge-cases/   Makefile, main.c, third_party/mycustomlib/
    ├── cpp-no-deps/    Makefile, main.cpp          (no external libraries)
    └── c-no-build/     hello.c only
```

Everything in `repos/` is **input**: each folder stands in for a repo a user would give Banana Chain, so it contains only what a real project would. Generated SBOMs live one level up, outside `repos/`, so they never get scanned as part of a fixture.

## Fixture repos and expected Syft results

| Fixture | Direct dependencies | Known-vulnerable dependency (for Sprint 2) | Expected components |
|---|---|---|---|
| `js-app` | `axios@1.21.1`, `react@19.3.1`, `vue@3.5.45`, `lodash@4.17.20` | `lodash@4.17.20` (CVE-2021-23337, command injection in `_.template`, fixed in 4.17.21) | **54** (53 `library` + 1 `file`) |
| `py-app` | `requests==2.32.5`, `urllib3==2.6.3`, `PyYAML==5.3.1`, `six==1.17.0`, `idna==3.20` | `requests` (CVE-2026-25645, fixed in 2.33.0), `urllib3` (CVE-2026-44431 and 4 more, fixed in 2.7.0+), `PyYAML` (CVE-2020-14343, fixed in 5.4). `six` and `idna` are clean. | **6** (5 `library` + 1 `file`) |
| `go-app` | `github.com/google/uuid v1.6.0`, `github.com/pkg/errors v0.9.1`, `golang.org/x/text v0.3.7` | `golang.org/x/text v0.3.7` (CVE-2022-32149, fixed in 0.3.8) | **5** (4 `library` + 1 `file`) |
| `empty-repo` | none | none | **0** |

C/C++ fixture repos
| Fixture | Build system | Expected build components |
|---|---|---|
| `c-make-app` | make | `ssl`, `crypto` → OpenSSL (`cpe:2.3:a:openssl:openssl`); `z` → zlib (`cpe:2.3:a:zlib:zlib`); `libxml-2.0` (from `pkg-config`) → libxml2 (`cpe:2.3:a:xmlsoft:libxml2`). `-Wall`, `-g` and `-L/usr/local/lib` are ignored. |
| `cpp-cmake-app` | cmake | None from the Makefile analyzer. Once the CMake parser (#62) lands: OpenSSL and zlib from `find_package` and `OpenSSL::SSL`, `OpenSSL::Crypto`, `ZLIB::ZLIB`. |
| `c-edge-cases` | make | `mycustomlib`: unknown, so marked `unmapped="true"` with no purl or CPE; evidence from both `-lmycustomlib` and `-Ithird_party/...` (vendored paths count as external). `m`, `pthread`: marked `system="true"`, mapped to glibc. `-lm -lpthread` are on a continuation line. |
| `cpp-no-deps` | make | None. Uses `CXX`, `CXXFLAGS`, `OBJECTS`, `$@` and `$^` but links no libraries. |
| `c-no-build` | none (C sources only) | None, and the scan doesn't fail. |


**What the counts include.** "Expected components" is the length of the `components` array in Syft's CycloneDX output:

- **`library`** entries are packages. For `js-app` this includes every transitive dependency in `package-lock.json` plus the root package `json-test-app` itself. For `go-app` it includes the main module `go-app` (version `UNKNOWN`) alongside its 3 dependencies. `py-app` has no lockfile, so Syft only reports the 5 listed packages.
- **`file`** entries are the manifest Syft read (`package-lock.json`, `requirements.txt`, `go.mod`). There is one per fixture.

**Empty scans omit `components`.** For `empty-repo`, Syft leaves the `components` key out entirely instead of writing `"components": []`. Code that reads SBOMs must treat a missing `components` key as zero components.

### How each repo was made

**js-app.** `package.json` was written by hand (`lodash` is pinned to an old version on purpose), and `package-lock.json` was generated with npm. Use `npm install --package-lock-only` to regenerate it, which writes the lockfile without creating `node_modules/` or running install scripts. **Never commit `node_modules/`**: Syft scans it and adds dozens of extra components, such as GitHub Actions from the packages' own CI workflows.

**py-app.** `requirements.txt` was written by hand with pinned versions. The comments in it note which packages are vulnerable.

**go-app.** `go.mod` and `go.sum` were generated with the Go toolchain. `main.go` imports all three dependencies so `go mod tidy` keeps them.

**empty-repo.** It's an empty folder with a `.gitkeep` so git tracks it. Syft ignores `.gitkeep`.

**c-make-app.** `Makefile` and `main.c` were written by hand. `LDLIBS` links `-lssl -lcrypto -lz`, and libxml2 comes from `$(shell pkg-config --libs libxml-2.0)` (its header path from `pkg-config --cflags`). `main.c` calls one function from each library so the link step actually needs them. It builds in the `banana-builder-c` image, which has the OpenSSL, zlib and libxml2 development packages. `-L/usr/local/lib` is there on purpose to check that library search paths aren't reported as dependencies.

**cpp-cmake-app.** `CMakeLists.txt` and `main.cpp` were written by hand. It uses `find_package(OpenSSL REQUIRED)` and `find_package(ZLIB REQUIRED)`, and links `OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB` with `target_link_libraries`. There's no `FetchContent`, because the sandbox build runs with `--network none`. Build it with `cmake -S . -B _build && cmake --build _build`. **Never commit `_build/`.**

**c-edge-cases.** `Makefile`, `main.c` and a small vendored library in `third_party/mycustomlib/` were written by hand. The Makefile builds `libmycustomlib.a` first, then links `-lmycustomlib -lm -lpthread`, with the system libraries on a continuation line. `-Ithird_party/mycustomlib/include` and `-Lthird_party/mycustomlib` point into the vendored folder. It builds with plain `make` and needs no extra packages.

**cpp-no-deps.** `Makefile` and `main.cpp` were written by hand. The Makefile uses variables (`CXX`, `CXXFLAGS`, `OBJECTS`) and automatic variables (`$@`, `$^`) but links no libraries, so it should produce no build components. It builds with plain `make`.

**c-no-build.** It's a single `hello.c` with no Makefile or CMakeLists, to check that C sources without a build system are detected and don't break the scan.

**Build output.** Run `make clean` (and delete `_build/`) after building any C/C++ fixture. Binaries, `.o` and `.a` files would otherwise be committed and could be picked up by Syft.

## Building the C/C++ projects

`c-edge-cases` and `cpp-no-deps` build with plain `make` (no extra libraries). `c-make-app` and `cpp-cmake-app` need the OpenSSL, zlib and libxml2 development packages, which are in `docker/builder-c.Dockerfile` (not yet in `docker/builder/Dockerfile`). From the repo root:

    docker build -f docker/builder-c.Dockerfile -t banana-builder-c .
    docker run --rm -v "$PWD/tests/fixtures/repos/c-make-app:/src:ro" banana-builder-c \
      sh -c "cp -r /src /tmp/b && cd /tmp/b && make && ./main"

For `cpp-cmake-app`, replace the last line with `sh -c "cp -r /src /tmp/b && cd /tmp/b && cmake -S . -B _build && cmake --build _build && ./_build/app"`.

Run `make clean` (and delete `_build/`) after building locally so build output isn't committed.

## Generated SBOM files

### `sample-syft-cyclonedx-<fixture>.json`

Real Syft output for each fixture, pretty-printed with `jq` (Syft writes compact single-line JSON; `jq .` only changes whitespace). From this folder:

```
for d in js-app py-app go-app empty-repo; do
  syft dir:repos/$d -o cyclonedx-json | jq . > sample-syft-cyclonedx-$d.json
done
```

Fields under `properties` like `syft:package:foundBy` and `syft:location:0:path` are Syft-specific extras, not required CycloneDX fields.

### `malformed-sbom.json`

A copy of `sample-syft-cyclonedx-py-app.json` with the required top-level fields **`bomFormat` and `specVersion` removed**:

```
jq 'del(.bomFormat, .specVersion)' sample-syft-cyclonedx-py-app.json > malformed-sbom.json
```

It should **fail** CycloneDX validation.

## Checking counts

```
for d in js-app py-app go-app empty-repo; do
  echo -n "$d: "; syft dir:repos/$d -o cyclonedx-json 2>/dev/null | jq '.components // [] | length'
done
```

`// []` handles the empty case. If any number changes, update the table above.