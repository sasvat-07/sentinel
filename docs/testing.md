# Testing and benchmarks

## Tests

```bash
cmake --preset debug && cmake --build --preset debug && ctest --preset debug
```

The presets `release`, `serial`, `asan-ubsan` and `tsan` work the same way. All of them run in CI.

## Coverage

```bash
cmake --preset coverage && cmake --build --preset coverage && ctest --preset coverage
gcovr --root . --filter src/core/ --filter src/detector/ \
  build/coverage/CMakeFiles/sentinel_core.dir
```

CI fails if fewer than 80% of the lines in `src/core` and `src/detector` run during the tests.

## Fuzzing

Needs Clang. Each target runs for 10 minutes every night.

| Target | Checks |
|---|---|
| `fuzz_scan` | Any bytes can be scanned; findings point at real text; reused buffers change nothing |
| `fuzz_config` | Any TOML is accepted or rejected cleanly, including hostile regexes |
| `fuzz_diff` | Any diff text is accepted or rejected cleanly |
| `fuzz_lines` | Lines and windows cover every byte, in order |

```bash
cmake --preset fuzz && cmake --build --preset fuzz
mkdir -p corpus && build/fuzz/fuzz_config -max_total_time=60 corpus rules
```

## Reports

```bash
cmake --preset serial && cmake --build --preset serial
cmake --preset release -DSENTINEL_BUILD_BENCHMARKS=ON && cmake --build --preset release
benchmarks/run.py                # docs/reports/performance.md; leave the machine idle meanwhile
benchmarks/accuracy_report.py    # docs/reports/accuracy.md
```

The first run downloads the pinned repositories and Gitleaks into `~/.cache`.

## Release

```bash
scripts/build_release.sh                  # dist/sentinel-VERSION-linux-x86_64.tar.gz and .sha256
scripts/test_package.sh dist/*.tar.gz     # installs it in clean containers and runs scripts/demo.sh
```

Both need Podman or Docker. If Debian's download server is slow, set `DEBIAN_MIRROR`, for example to
`http://ftp.de.debian.org`.

To publish, set the date in `CHANGELOG.md`, merge, then tag the commit on `main` as `vVERSION` and push the tag. The
release workflow builds, tests and publishes the tarball.
