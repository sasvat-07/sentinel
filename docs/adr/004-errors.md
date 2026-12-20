# ADR-004: Error Handling Model

- **Status:** Accepted
- **Date:** 2026-12-20
- **Decision:** Use exceptions inside module internals where appropriate, and expose a small `sentinel::Result<T>` type at module borders (since `std::expected` requires C++23 and Sentinel targets C++20).

## Rationale

- Keeps the codebase clean C++20 across GCC 12+, GCC 13+, and Clang.
- Makes failure modes explicit at module boundaries (`core`, `git`, `scanner`, `report`) without forcing every caller to memorize which exceptions a callee may throw.
- Aligns cleanly with OpenMP's rule that **no exception may ever escape a parallel region** (every loop iteration catches exceptions and converts them to `ScanError`).

## Interface

```cpp
struct Error {
    std::string message;
    int code = 0;  // optional errno or exit code
};

template <typename T>
class Result { /* value or Error, with ok(), value(), error() */ };
```

## Consequences

- Error messages must be actionable and **never contain raw secret values**.
- CLI exit codes are strictly defined: `0` clean, `1` findings, `2` error, `130` interrupted.
- Unreadable files during a scan are recorded as `ScanError` entries and reported as warnings without aborting the entire scan.
