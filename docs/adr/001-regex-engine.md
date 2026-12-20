# ADR-001: Regex Engine Selection

- **Status:** Accepted
- **Date:** 2026-12-20
- **Decision:** Use **PCRE2 (8-bit, JIT-enabled)** with immutable compiled `pcre2_code*` objects shared read-only and per-thread `pcre2_match_data` / `pcre2_match_context` instances (bounded by match/depth limits).

## Context

Sentinel scans large source repositories line-by-line against dozens of Gitleaks-style regular expression rules, parallelized with OpenMP. The regex engine must be:

1. Fast on single-threaded scans (high MB/s).
2. Scalable across multiple CPU cores without internal lock contention.
3. Compatible with Gitleaks-style rule syntax (inline flags, lookarounds, backreferences).
4. Safe against catastrophic backtracking (ReDoS).
5. Easy to build and pin with CMake `FetchContent`.

## Benchmark Spike (50 MiB Sample)

Measured on:
- **CPU:** 11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz (4 physical cores / 8 logical threads)
- **Compiler:** GCC 16.2.1 (`-O3 -std=c++20 -pthread`)
- **Libraries:** RE2 11.0.0, PCRE2 10.49, libstdc++ `std::regex`
- **Sample:** 50.00 MiB (1,168,697 lines), 4 representative secret rules (AWS access key ID, GitHub PAT, PEM private key header, generic secret assignment), no keyword prefilter. Reproducible via [regex_spike.cpp](../../benchmarks/regex_spike.cpp).

| Engine | Threads | Time (s) | Throughput (MiB/s) | Speedup vs 1T | Matches |
|---|---:|---:|---:|---:|---:|
| RE2 (shared instance) | 1 | 1.2731 | 39.3 | 1.00x | 585 |
| RE2 (shared instance) | 2 | 1.0126 | 49.4 | 1.26x | 585 |
| RE2 (shared instance) | 4 | 0.7822 | 63.9 | 1.63x | 585 |
| RE2 (shared instance) | 8 | 0.6879 | 72.7 | 1.85x | 585 |
| RE2 (per-thread instances) | 1 | 1.3009 | 38.4 | 1.00x | 585 |
| RE2 (per-thread instances) | 2 | 0.6628 | 75.4 | 1.96x | 585 |
| RE2 (per-thread instances) | 4 | 0.3351 | 149.2 | 3.88x | 585 |
| RE2 (per-thread instances) | 8 | 0.2739 | 182.5 | 4.75x | 585 |
| **PCRE2-JIT (per-thread match_data)** | **1** | **0.3668** | **136.3** | **1.00x** | **585** |
| **PCRE2-JIT (per-thread match_data)** | **2** | **0.1767** | **283.0** | **2.08x** | **585** |
| **PCRE2-JIT (per-thread match_data)** | **4** | **0.0850** | **588.0** | **4.31x** | **585** |
| **PCRE2-JIT (per-thread match_data)** | **8** | **0.0854** | **585.5** | **4.30x** | **585** |
| `std::regex` (5 MiB subset) | 1 | 2.2081 | 2.3 | 1.00x | 59 |
| `std::regex` (5 MiB subset) | 2 | 1.1231 | 4.5 | 1.96x | 59 |
| `std::regex` (5 MiB subset) | 4 | 0.5562 | 9.0 | 3.97x | 59 |
| `std::regex` (5 MiB subset) | 8 | 0.4603 | 10.9 | 4.80x | 59 |

### ReDoS Safety Test: `(a+)+$`

| Engine | Input | Result | Time |
|---|---|---|---:|
| RE2 | 28 × `'a'` + `'!'` | no match (linear time) | 0.022 ms |
| PCRE2-JIT (`match_limit=100000`) | 28 × `'a'` + `'!'` | `rc=-47` (`PCRE2_ERROR_MATCHLIMIT`) | 0.567 ms |
| `std::regex` | 22 × `'a'` + `'!'` | no match (exponential) | 1435.216 ms |

### Syntax Compatibility (Gitleaks-style features)

| Feature | RE2 | PCRE2 |
|---|---|---|
| Inline `(?i)` | yes | yes |
| Lookbehind `(?<=...)` | **no** | yes |
| Lookahead `(?!...)` | **no** | yes |
| Backreferences `\1` | **no** | yes |

## Rationale

- **Throughput & scaling:** PCRE2-JIT is **3.5x faster than RE2** and **59x faster than `std::regex`** on 1 thread, and saturates all 4 physical cores at **588.0 MiB/s** (4.31x speedup, 3.2x faster than per-thread RE2 even at 8 threads).
- **Contention observation:** Sharing a single RE2 instance collapsed 8-thread scaling to 1.85x due to lazy-DFA cache contention; PCRE2's immutable `pcre2_code` with per-thread `pcre2_match_data` exhibits zero contention.
- **Syntax:** PCRE2 supports full Gitleaks-style syntax (lookarounds, backreferences, inline flags), avoiding costly rule rewrites.
- **Build simplicity:** PCRE2 is pure C with zero transitive dependencies (whereas RE2 requires Abseil).

## Consequences & Mitigations

- **ReDoS mitigation:** Every `pcre2_match_context` enforces `match_limit`, `depth_limit`, and `heap_limit`. Long lines are also split into overlapping 64 KiB windows (256 B overlap).
- **Thread safety:** `pcre2_code*` is compiled once and frozen (`const`) before parallel regions. Calls to `scan_buffer(path, content, rules, opt)` without an explicit scratch object allocate local `match_data`/`match_context` so concurrent `std::thread` calls remain pure and race-free. An overload accepting `ScanScratch&` allows zero-allocation reuse in the OpenMP loop (`PerThread<ScanScratch>`).
- **Sanitizers / W^X fallback:** If `pcre2_jit_compile` is disabled (e.g., ASan/TSan presets) or fails at runtime, matching transparently falls back to `pcre2_match`.
