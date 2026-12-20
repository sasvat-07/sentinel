# ADR-005: Parallel Execution Strategy (OpenMP)

- **Status:** Accepted
- **Date:** 2026-12-20
- **Decision:** Use an OpenMP 4.5 `parallel for` loop over a pre-collected, size-sorted (largest-first) `std::vector<FileTask>`, with `schedule(dynamic, 1)`, thread-local buffers/results, a single `critical` merge per thread, and deterministic post-merge sorting.

## Rationale

- **Simplicity & safety:** Replaces the retired hand-written thread-pool / bounded-queue / `std::jthread` design with well-understood OpenMP 4.5 constructs supported by GCC (`libgomp`) and Clang (`libomp`).
- **Load balance:** Repository file sizes are heavily skewed. Sorting largest-first (LPT heuristic) combined with `schedule(dynamic, 1)` minimizes tail idle time.
- **Serial stages by design:**
  - Stage A `DISCOVER` (serial): `git ls-files -z` or `std::filesystem` walk → `std::vector<FileTask>{path, size}`.
  - Stage B `SCAN` (OpenMP in Phase 2; serial loop in Phase 1): read file → `scan_buffer()` → thread-local findings.
  - Stage C `MERGE` (serial): concatenate thread-local results, sort deterministically by `(file, line, column, rule_id)`.
  - Stage D `REPORT` (serial): redaction, text/JSON/SARIF output, exit code.
- **Tiny-scan fast path:** `if (n > parallel_min_files)` (default 16) avoids thread-team startup overhead on small commits/hooks.
- **Header isolation:** `include/sentinel/core/parallel.hpp` is the **only** header allowed to include `<omp.h>`, providing identical serial fallbacks when `SENTINEL_OPENMP=OFF`.

## Consequences

- Phase 1 builds with OpenMP wired and tested (`test_openmp_smoke.cpp`), while `scanner/parallel_scan.cpp` executes Stage B serially using the exact interfaces Phase 2 will parallelize.
- Cooperative cancellation uses a lock-free `std::atomic<bool>` (`static_assert(std::atomic<bool>::is_always_lock_free)`) instead of `#pragma omp cancel` to avoid requiring `OMP_CANCELLATION=true` in the user's environment.
- Automatic thread count honors `CLI --workers` > `OMP_NUM_THREADS` > capped default (16) to guard against oversubscription in cgroup-limited containers.
- Race detection tests `scan_buffer()` from a plain `std::thread` harness under TSan to avoid `libgomp` false positives; the full OpenMP binary is verified under ASan and UBSan.
