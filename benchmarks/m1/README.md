# Apple M1 measurements

These are local experimental builds on an eight-core Apple M1 running macOS
27.2.1. All comparisons use the locked release profile, Homebrew Rust 1.100.1
and LLVM 23.1.7 without added CPU or math flags. The [benchmark
guide](../README.md) describes the workloads, pairing and uncertainty.

## Historical reference

[Five paired rounds](reference.csv) used `--workers 1 8 --reports 1 --cases
prefix suffix --rounds 5 --seed 20261217` on 17 December 2026. Each sample
ends at the first progress report. Divide total trials by total wall time
for the rates below. These are short search rates and exclude export.

| Case | Workers | v0.1.1 | v0.2.0 | Ratio |
| --- | ---: | ---: | ---: | ---: |
| Prefix | 1 | 2,667 | 744,679 | 279× |
| Suffix | 1 | 2,655 | 664,627 | 250× |
| Prefix | 8 | 11,225 | 4,027,523 | 359× |
| Suffix | 8 | 11,556 | 3,572,166 | 309× |

v0.1.1 searches one candidate per preview. v0.2.0 and later search up
to 1,024 related rotations. The ratios compare address trials. The
number of independent seeds processed per second is a different quantity.
The development baseline for the comparisons below is v0.2.0.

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

## v0.2.2 against v0.2.1

[Pairing the two SHA-256 stages](sha.md) on Arm cores with SHA-256 instructions
improved **complete search throughput by 22.8%**. The 95% interval was
+13.1% to +31.1%. Independent sustained runs gained **12.7%** (+9.5% to +15.4%).
The speedup was positive in every workload in both series. The difference
between the two estimates and the spread of baseline rates illustrate the
uncertainty on a shared desktop.

| Case | Complete v0.2.1 | Complete v0.2.2 | Change | Sustained v0.2.1 | Sustained v0.2.2 | Change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Prefix | 3,931,694 | 4,895,638 | +24.5% | 4,642,904 | 5,143,673 | +10.8% |
| Suffix | 3,822,358 | 4,438,482 | +16.1% | 4,015,702 | 4,572,087 | +13.9% |
| Mixed | 3,836,381 | 4,910,316 | +28.0% | 4,675,435 | 5,307,556 | +13.5% |

On 17 December 2026 the order seed was 20261218 for [16 complete
rounds](v0.2.2-complete.csv), [six sustained rounds](v0.2.2-steady.csv)
and [48 easy rounds](v0.2.2-easy.csv). Median easy-match latency changed
from 36.53 to 34.11 ms with one worker, and from 48.43 to 44.15 ms with
eight workers. This case mainly measures startup, key generation and export.

The optimized path passed the differential tests for every input alignment
and the full search and export fixtures. The executable also passed wallet
recovery, signing and block acceptance under both Core 1.0.1 regtest modes.
Rust 1.88 and the six cross-target checks above passed. The x86-64 macOS
release tests ran under Rosetta for compatibility coverage only.

## Executables

| Build | SHA-256 of the measured local file |
| --- | --- |
| v0.1.1 | `5bfe8dd075a805e8c29c559f75058afa57f1e5a28404694dba4cebecbb569476` |
| v0.2.0 | `3a8d17281c3daa6b63dc35bd860ab2f586cde74b23429e4845ee2121e0e74985` |
| v0.2.1 | `a9b8d25b05e0d765048d348188ab89c4faf19084fa76a64323b5787d0490f322` |
| v0.2.2 | `f4a3e389fae120fd6fb7ef8cb4392295907a1059a84b7401128038bf60f11217` |
