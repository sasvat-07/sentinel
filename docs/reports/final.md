# Final report: Sentinel 1.0

Sentinel is a secrets scanner for the command line, written in C++20 with OpenMP. It finds hardcoded credentials in
files and blocks commits that add them.

## Goals and evidence

| Goal | Result | Evidence |
|---|---|---|
| A staged secret blocks a commit; a clean commit passes | **Met** | `tests/test_hook.cpp`; `scripts/demo.sh`, also run in clean Debian, Ubuntu and Fedora containers |
| Same output for any number of threads | **Met** | `tests/test_parallel_scan.cpp`; identical for 1 to 16 threads and the serial build on 28,822 files ([performance](performance.md)) |
| Parallel is measurably faster than serial | **Met** | 2.50 s to 0.80 s with 8 threads, 3.1 times as fast, on a 4-core laptop ([performance](performance.md)) |
| Precision and recall of at least 0.90 on a labeled corpus | **Met on synthetic data only** | Synthetic: 1.000 and 0.995. `leaky-repo`: precision 1.000 but recall 0.868 ([accuracy](accuracy.md)) |
| Honest, reproducible comparison with Gitleaks | **Met** | One command per report; pinned versions and commits; limits stated in each report |
| Installs and runs on a clean system | **Met** | `scripts/build_release.sh` and `scripts/test_package.sh`, run in CI |

## What it does

- 79 rules for known credential formats and common variable names, plus an entropy check for random strings
- A confidence for every finding, based on its surroundings, so that placeholders and test data do not block
- Scans of directories, or of only the lines staged for commit (about 20 ms for a small commit)
- Baselines, allowlists and ignore comments; text, JSON and SARIF reports
- A Git hook that keeps existing hooks working, and support for the pre-commit framework

## How it works

1. Git lists the files, or Sentinel walks the directory.
2. The files are sorted by size and shared out one at a time to the threads. Each thread has its own buffers, so the
   scan needs no locks.
3. For each line, one pass finds which rules' keywords occur. Only those rules run their regex.
4. Findings are scored, sorted and reported, so the order in which threads finish does not matter.

The reasons are in the [decision records](../adr) and the [thread-safety rules](../thread-safety.md).

## Compared with Gitleaks 8.30.1

- **Speed:** with the same 57 rules and files, both found the same secrets. Gitleaks took 4.6 to 9.5 times as long, or
  3.5 to 6.1 times without its start-up time.
- **False alarms** on 2 million lines of code not used for tuning: 10 for Sentinel, 12 for Gitleaks. That is too close
  to call.
- **Gitleaks does more:** it scans Git history and archives, decodes values, and runs on more systems.

## What did not help

- **More threads than cores.** Going from 4 to 8 threads on 4 cores gives 2.6 to 3.1 times the serial speed. Listing
  files is not parallel and takes 42% of the time by then.
- **`mmap`** took 1.7 times as long as `read`.
- **Pinning threads and sorting files** made no measurable difference. Splitting huge files was not worth building.
- **A trigram filter before the keyword search** made scans slower and was removed.

## What is not known

- **Recall on real code that was kept out of tuning.** The held-out repository, `wrongsecrets`, has no labels yet.
- **Whether the `leaky-repo` labels are right.** Claude drafted them, and nobody has reviewed them yet.
- **Speed on other machines.** Everything was measured on one laptop.
- **Security beyond the [review](../security.md)** done during development. There was no independent audit.

## Run it yourself

```bash
cmake --preset release && cmake --build --preset release && ctest --preset release
scripts/demo.sh                                       # the main workflow
scripts/build_release.sh && scripts/test_package.sh dist/*.tar.gz
```

[testing.md](../testing.md) covers the other test builds, coverage, fuzzing, and how to regenerate the reports.
