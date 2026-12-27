# Phase 1 Serial Baseline (`T1`)

This file records the reference serial baseline (`SENTINEL_OPENMP=OFF`, `Release` preset) used as the `T1` denominator for Phase 2+ speedup claims.

## Reproduction Command

```bash
cmake --preset serial -DSENTINEL_WERROR=ON
cmake --build --preset serial

python3 scripts/generate_corpus.py \
  --out /tmp/sentinel_baseline \
  --seed 2026 --files 500 --lines 2500 --secrets 50

./build/serial/sentinel scan /tmp/sentinel_baseline \
  --format json --exclude ground_truth.json --timing
```

## Environment

- **CPU:** 11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz (4 physical cores / 8 logical threads)
- **OS:** Linux (x86_64)
- **Compiler:** GCC 16.2.1 (`-O3 -DNDEBUG -std=c++20`)
- **OpenMP:** Disabled (`SENTINEL_OPENMP=OFF`)
- **Regex engine:** PCRE2 10.44 (JIT enabled)
- **Cache state:** Warm (2 warmup runs + 10 measured runs)

## Corpus Summary

- **Generator:** `scripts/generate_corpus.py --seed 2026 --files 500 --lines 2500 --secrets 50`
- **Files scanned:** 500
- **Bytes scanned:** 40,032,146 bytes (38.18 MiB)
- **Findings:** 50 / 50 injected secrets found (0 false positives)

## Results (Median of 10 Runs, 2026-12-27)

| Metric | Value | Share of Wall Time |
|---|---:|---:|
| **Total wall time (`T1`)** | **0.5229 s** | 100.0% |
| End-to-end throughput | **73.0 MiB/s** | — |
| Stage A: `discover` (fs walk) | 0.0183 s | 3.5% |
| Sort (largest-first) | 0.0001 s | <0.1% |
| Stage B: `scan` | **0.5007 s** (**76.2 MiB/s**) | **95.8%** |
| Stage C: `merge_sort` | <0.0001 s | <0.1% |
| Peak RSS | **13.52 MiB** | — |

Individual wall times (s): `[0.5197, 0.5128, 0.5185, 0.5331, 0.5309, 0.5171, 0.5261, 0.5276, 0.5175, 0.5288]`

The first recording (2026-12-20) was 0.6777 s. No performance work happened in between, so the
difference is most likely machine state (clock speed, background load). Measure `T1` and `Tp` in the same session when
computing speedup.

## Notes for Phase 2

- Stage B dominates runtime (**95.8%**), confirming that parallelizing only Stage B with OpenMP leaves a small serial fraction (~4.2%) suitable for meaningful multi-core scaling.
- `per-thread` `ScanScratch` and read buffer reuse keep baseline memory footprint low (13.52 MiB RSS).
