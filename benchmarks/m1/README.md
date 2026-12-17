# Apple M1 measurements

These are local experimental builds on an eight-core Apple M1 running macOS
27.2.1. All comparisons use the locked release profile, Homebrew Rust 1.100.1
and LLVM 23.1.7 without added CPU or math flags. The [benchmark
guide](../README.md) describes the workloads, pairing and uncertainty.

## v0.2.1 against v0.2.0

The audited four-lane RIPEMD-160 path with NEON improved **complete search
throughput by 19.5%** across three workloads. The paired bootstrap interval
was +14.7% to +24.3%. Separate sustained runs gained **22.4%** (+15.3% to
+27.8%). Each entry is trials per second on eight workers.

| Case | Complete v0.2.0 | Complete v0.2.1 | Change | Sustained v0.2.0 | Sustained v0.2.1 | Change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Prefix | 3,543,511 | 4,289,434 | +21.1% | 3,238,453 | 3,995,427 | +23.4% |
| Suffix | 3,337,316 | 4,195,913 | +25.7% | 3,062,788 | 3,573,083 | +16.7% |
| Mixed | 3,621,396 | 4,065,625 | +12.3% | 3,261,965 | 4,153,654 | +27.3% |

On 17 December 2026 the run used order seed 20261217, [16 complete rounds](v0.2.1-complete.csv)
and [six rounds of ten-second searches](v0.2.1-steady.csv). For a guaranteed
`T` match, [48 rounds](v0.2.1-easy.csv) gave median process times of 31.28 →
30.20 ms with one worker and 40.59 → 39.80 ms with eight. These small changes
are sensitive to scheduling and storage latency. Machine load and temperature
vary, so compare within each paired study.

The default, scalar and portable configurations passed the 65,536 script-hash
comparisons and all 2,048 rotated WIF and signature round trips. The default
executable passed both wallet harness modes with the verified Core 1.0.1 arm64
archive. Rust 1.88 host checks and Rust 1.100.1 type checks for both x86-64
and AArch64 Windows MSVC, Linux GNU and Linux musl also passed. These checks
do not establish native performance on other machines.

## Executables

| Build | SHA-256 of the measured local file |
| --- | --- |
| v0.2.0 | `3a8d17281c3daa6b63dc35bd860ab2f586cde74b23429e4845ee2121e0e74985` |
| v0.2.1 | `a9b8d25b05e0d765048d348188ab89c4faf19084fa76a64323b5787d0490f322` |
