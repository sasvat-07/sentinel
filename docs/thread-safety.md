# Thread-Safety Contract

Every contributor and code review on Sentinel enforces the following rules (from Section 2.3 of the implementation plan):

1. **`RuleSet` is immutable after load.** Nothing in the scan path writes to shared state on `RuleSet` or `CompiledRule`.
2. **`scan_buffer()` is a pure function of its inputs:** no globals, no mutable `static` locals, no logging, no stdout/stderr printing.
   - The 4-argument overload `scan_buffer(path, content, rules, opt)` allocates any per-call regex scratch locally so it is 100% safe to call from arbitrary concurrent `std::thread`s or OpenMP workers.
   - The 5-argument overload `scan_buffer(path, content, rules, opt, scratch)` accepts a caller-owned per-thread `ScanScratch` so OpenMP workers reuse allocations without sharing state.
3. **Per-thread buffers and results.** Each worker owns its file-read buffer, `ScanScratch`, findings vector, and error vector (declared inside the parallel region). Results are merged once per thread after the loop.
4. **Loop counters use OpenMP `reduction`.** Never increment a shared counter inside the scan loop (avoids data races and false sharing).
5. **No exception escapes a parallel region.** Every loop iteration body is wrapped in `try { ... } catch (const std::exception&) ... catch (...)`.
6. **No `break`, `return`, or `goto` out of an `omp for` loop.** Use `continue` together with the lock-free `StopFlag`.
7. **No non-reentrant libc calls in the scan path.** Never call `strtok`, `localtime`, `rand`, or `strerror`.
8. **Regex engine objects are compiled before the parallel region.** `pcre2_code*` is immutable after compilation/JIT; mutable match state (`pcre2_match_data`, `pcre2_match_context`) is strictly per-thread via `PerThread<ScanScratch>` or per-call local storage.
9. **No secret values in logs or errors.** Errors record rule ID, file path, and reason — never the matched secret.
10. **Header isolation.** `include/sentinel/core/parallel.hpp` is the only header that includes `<omp.h>`.

## Code Review Checklist

- [ ] Does any new function in `detector/*` or `scanner/*` touch a global or `static` non-`const` variable?
- [ ] Does any code inside `scan_buffer()` perform I/O, logging, or printing?
- [ ] Are all references to `RuleSet` and `ScanOptions` marked `const`?
- [ ] Are regex match buffers/contexts strictly per-thread?
- [ ] Can any exception escape an OpenMP loop iteration?
- [ ] Are findings sorted deterministically by `(file, line, column, rule_id)` before reporting?
- [ ] Are tests for concurrent `scan_buffer()` calls (`test_thread_safety.cpp`) passing under TSan?
