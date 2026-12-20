# Sentinel

C++20 parallel secrets scanner (OpenMP edition).

## Status: Phase 1 — Foundations & OpenMP-ready Serial Prototype

Implemented in Phase 1:
- CMake + Ninja build with presets: `debug`, `release`, `serial`, `asan-ubsan`, `tsan`
- OpenMP wiring isolated in [`include/sentinel/core/parallel.hpp`](include/sentinel/core/parallel.hpp) with serial fallback (`SENTINEL_OPENMP=OFF`)
- Architecture Decision Records: [ADR-001](docs/adr/001-regex-engine.md) to [ADR-005](docs/adr/005-parallel-strategy.md)
- [Thread-safety contract](docs/thread-safety.md)
- Core domain model (`Severity`, `Rule`, `Finding`, `RuleSet`, `Result<T>`, public-domain SHA-256)
- File discovery (`git ls-files -z` via `posix_spawn`, or `std::filesystem` walk with `.sentinelignore` and built-in excludes) and binary/size/symlink filters
- Detection engine v0 (`memchr` line splitting, overlapping 64 KiB windows, keyword prefilter, PCRE2-JIT regex matching, entropy pass, starter rules: AWS access key ID, GitHub PAT, PEM private key header)
- Serial pipeline (`discover -> filter -> sort by size -> read -> scan_buffer -> sort findings -> report`), CLI (`sentinel scan [path]`), text & JSON reporters with default redaction, exit codes (`0`, `1`, `2`, `130`), and `--timing`
- Deterministic corpus generator ([`scripts/generate_corpus.py`](scripts/generate_corpus.py)) and Catch2 test suite (including `std::thread` race harness and OpenMP smoke test)
- Serial baseline recorded in [`benchmarks/baseline_phase1.md`](benchmarks/baseline_phase1.md)

## Quick Start

```bash
cmake --preset release
cmake --build --preset release
ctest --preset release

./build/release/sentinel scan . --format text --timing
```

## CLI Usage

```text
sentinel scan [path] [OPTIONS]
  --format text|json       Output format (default: text)
  --max-size MB            Maximum file size to scan in MiB (default: 10)
  --exclude PATTERN        Extra path/name substring or glob pattern to exclude (repeatable)
  --workers N (-j, --jobs) Worker thread count (0 = auto; stored for Phase 2, serial in Phase 1)
  --timing                 Print per-stage wall-clock timings to stderr
  --verbose                Print scan summary and effective settings to stderr
  --no-redact              Show raw secret values (disabled by default)
```

Exit codes: `0` clean, `1` findings, `2` error, `130` interrupted.

## Build Presets

| Preset | Purpose |
|---|---|
| `debug` | Debug build with OpenMP enabled |
| `release` | Optimized build with OpenMP enabled |
| `serial` | Optimized build with `SENTINEL_OPENMP=OFF` (baseline `T1`) |
| `asan-ubsan` | Debug build with ASan + UBSan + OpenMP (PCRE2 interpreter for full instrumentation) |
| `tsan` | Debug build with TSan (`SENTINEL_OPENMP=OFF`, `std::thread` race harness) |
