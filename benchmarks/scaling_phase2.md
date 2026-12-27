# First Scaling Measurement (2026-12-27)

An early check that the OpenMP loop pays off. The full benchmark study comes later.

## Setup

- **CPU:** Intel Core i5-1135G7, 4 physical cores / 8 threads, `powersave` governor
- **Compiler:** GCC 16.2.1, `Release`; `T1` is the `serial` preset (`SENTINEL_OPENMP=OFF`)
- **Corpus:** `scripts/generate_corpus.py --seed 7 --files 5000 --lines 500 --secrets 200` (75.46 MiB)
- **Method:** warm cache, 10 rounds, setups interleaved in one session, medians reported. The machine
  was not idle (load average about 4), so treat small differences with care.

```bash
sentinel scan <corpus> --format json --exclude ground_truth.json --timing -j N
```

## Results

| Setup | Wall (s) | Min-max (s) | Speedup | Efficiency | Scan stage (s) | Scan-stage speedup |
|---|---:|---:|---:|---:|---:|---:|
| serial build | 1.222 | 1.211-1.234 | 1.00 | - | 1.042 | 1.00 |
| 1 thread | 1.225 | 1.204-1.252 | 1.00 | 1.00 | 1.044 | 1.00 |
| 2 threads | 0.710 | 0.695-0.745 | 1.72 | 0.86 | 0.531 | 1.96 |
| 4 threads | 0.461 | 0.454-0.467 | 2.65 | 0.66 | 0.278 | 3.75 |
| 8 threads | 0.385 | 0.382-0.392 | 3.17 | 0.40 | 0.205 | 5.09 |

- JSON output was byte-identical for all five setups.
- Load imbalance (busiest thread over mean) was 1.00, so dynamic scheduling works well here. Generated
  file sizes are fairly even; real repositories will be harder.
- A staged scan of 3 changed files in a 2500-file repository took 17.7 ms (median of 30).

## What limits it

The scan stage scales nearly linearly to the 4 physical cores. Total time does not, because
discovery is serial and takes a constant 0.17 s: 14% of the serial run but 44% of the 8-thread run.
It opens every file to check for NUL bytes, and the scan stage then opens it again. Moving that check
into the parallel stage is the obvious next optimization.
