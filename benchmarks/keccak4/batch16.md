# Sixteen-key batches

The worker now hashes 16 rotations at a time instead of four. On a Xeon
with AVX-512 the search ran **3.4 times as fast as v0.2.3** and 2.4 times
as fast as the branch before this change. A performance core of an Apple M1
gained **11.6%** over v0.2.3. Both use one worker. Eight workers on the M1
gained [less](#rust-11010-and-eight-workers). The code shipped in v0.2.5.

## Results

Trials per second on one thread, 28 December 2026. Each rate divides all
trials by the total time over five rounds on the Xeon and ten on the M1, with
prefix, suffix and mixed patterns in every round. Alternate rounds ran the
builds in reverse order. [All samples](batch16.csv), series `releases`.

| Build | Xeon Platinum 8370C | Apple M1 |
| --- | ---: | ---: |
| v0.2.3 | 399,122 | 1,240,137 |
| `b75dd9b`, before this change | 568,908 | 1,238,130 |
| `d530973`, after it | 1,376,514 | 1,384,100 |

A second Xeon session measured the steps one by one over four rounds
(series `steps`). It also turned off CPU detection to stand in for other
processors. **These are emulations on the same Xeon**, not measurements of
older CPUs, which have different clock speeds and execution units.

| Xeon build | Trials/s | Change |
| --- | ---: | ---: |
| `b75dd9b` | 562,118 | |
| + 16 lanes and SIMD RIPEMD-160 | 761,756 | +35.5% |
| + AVX2 sampler | 800,510 | +5.1% |
| + SHA-256 in 16 lanes | 1,329,933 | +66.1% |
| SHA-NI and AVX2, no AVX-512: before | 529,202 | |
| SHA-NI and AVX2, no AVX-512: after | 717,619 | +35.6% |
| The same with `x86-sha2` | 676,274 | −5.8% |
| AVX2 without SHA-NI: before | 170,734 | |
| AVX2 without SHA-NI: after | 729,394 | 4.3 times |

The two-stream SHA-NI build ranged from 1.36 to 1.64 seconds per pattern,
wider than any other build. It stays opt-in.

## Rust 1.101.0 and eight workers

The rates above used Rust 1.100.1. The releases use Rust 1.101.0, so the
comparison was repeated with all three versions built by it. On the M1,
one worker ran six alternating rounds (series `rust-1.101.0`). Three more used
`taskpolicy -b`, which keeps a process on the efficiency cores at reduced
clock speed (series `rust-1.101.0-efficiency-cores`). Eight workers ran five
paired rounds of [five-second searches](v0.2.5-steady.csv).

| M1 trials/s | v0.2.3 | v0.2.4 | v0.2.5 | v0.2.5 against v0.2.3 |
| --- | ---: | ---: | ---: | ---: |
| One worker, performance core | 1,249,979 | 1,245,273 | 1,394,050 | +11.5% |
| One worker, efficiency core | 446,454 | | 448,899 | +0.5% |
| Eight workers, prefix | 6,402,914 | 6,378,026 | 6,746,707 | +5.4% |
| Eight workers, suffix | 6,275,031 | 6,238,410 | 6,630,899 | +5.7% |
| Eight workers, mixed | 6,278,437 | 6,315,272 | 6,665,582 | +6.2% |

The eight-worker gain averages 5.7%, with a 95% interval of 5.3 to 6.2%. A
macOS system process used three to four cores throughout, so the absolute
rates are low and an idle M1 may gain a different amount. v0.2.4 matched
v0.2.3 (−0.1%, interval −0.7 to +0.5%). Its changes target x86-64.

The efficiency cores have fewer vector units. Interleaving four batches
doubled RIPEMD-160 speed on the performance cores but added only 20% there.

On the Xeon, five alternating rounds with one worker, after a warm-up round
(series `rust-1.101.0`), gave 386,935 trials/s for v0.2.3, 557,975 for
v0.2.4 and 1,296,702 for v0.2.5, **3.4 times v0.2.3**.

## Cost of each backend

Nanoseconds per input, median of three runs (two for SHA-NI). The script hash
covers two SHA-256 and two RIPEMD-160 evaluations.

| CPU | Backend | RIPEMD-160 | Script hash | Checksum |
| --- | --- | ---: | ---: | ---: |
| Xeon | AVX-512, 16 lanes | 11.8 | 341 | 42.8 |
| Xeon | AVX2, 8 lanes | 27.3 | 828 | 100.4 |
| Xeon | SHA-NI, 2 streams | | 800 | 96.5 |
| Xeon | SSE2, 4 lanes | 57.0 | | |
| Xeon | scalar | 186.5 | | |
| M1 | NEON, 4 × 4 lanes, paired SHA-256 | 34.0 | 399 | 44.2 |
| M1 | scalar | 76.5 | | |

The program selects AVX-512 when the CPU has AVX-512BW. Otherwise it uses
RustCrypto's SHA-256 on CPUs with SHA-NI and eight AVX2 lanes on CPUs without
it. RIPEMD-160 takes the widest of AVX-512, AVX2 and SSE2.

## Why it works

- **x86-64 RIPEMD-160 was scalar.** LLVM did not vectorize the portable
  four-lane code. It now uses intrinsics with the same round schedule.
- **One vector per step wastes the M1.** Every RIPEMD-160 step waits for the
  one before. Four interleaved batches fill the gaps: 70 ns per hash became
  34 ns.
- **SHA-NI is not the limit on this Xeon.** It hashes one block in about
  50 ns. Sixteen AVX-512 lanes need about 20 ns per block, including the
  transposition.

## Tried and rejected

| Experiment | Result |
| --- | --- |
| NEON, 8 interleaved lanes | 98 ns per hash. The compiler ordered the two halves one after the other |
| The same with a barrier after each step | 40 ns |
| NEON, 12 lanes | 33 ns, but 12 does not divide 1,024 |
| ARM SHA3 three-input logic, 4 and 8 lanes | 71 and 101 ns |
| Preview compiled for AVX2 as a whole | 0 to +3% on the Xeon. The forced inlining cost 6% on the M1 |
| Preview compiled for AVX-512 | No faster than the baseline build |
| Four-coefficient sampler on the M1 | −2.5%, so ARM keeps the scalar scan |

## What to try next

Previewing now costs about as much as hashing on the Xeon, near 340 ns of
each 730 ns trial. The estimates below come from isolated loops.

1. **Measure other processors.** Paired SHA-NI and the AVX2 path have only
   run on an Ice Lake Xeon. Linux kernel measurements of a similar two-stream
   kernel found [about 4% on Ice Lake and 98% on Zen 4](https://lists.infradead.org/pipermail/linux-arm-kernel/2024-May/926384.html).
   Test `x86-sha2` on an AMD CPU without AVX-512 before changing defaults.
2. **Keccak in the preview.** It takes about two thirds of a preview on both CPUs.
   Eight states in AVX-512 registers could reduce it. The `keccak` crate
   offers four, so this needs new unsafe code that handles secret seeds.
3. **One FFT for f + ig.** It replaced two transforms at 7.0 instead of
   10.9 µs per pair on the Xeon and 2.8 instead of 4.6 µs on the M1. The gain
   is at most 3% and 1%. The rounding differs, so it could change which pair
   passes near the norm bound. That needs a separate decision.
4. **AVX2 for the quotient and range checks.** At most 1.5% on the Xeon.
5. **M1 efficiency cores.** They run half of the workers and gained nothing.
   Find out which other stage lost the 20% gained in RIPEMD-160.

## Reproduction

Rust 1.100.1 and the release profile on both hosts. The Xeon was a two-vCPU
GitHub Codespace, pinned to vCPU 1. The M1 ran macOS 27.2 with its normal
background load. Compare builds within a host and a session.

```sh
cargo test --locked --release --bin tdc-vanity --no-run
cargo test --locked --release --bin tdc-vanity fixed_work_search -- --ignored --nocapture --test-threads=1
cargo test --locked --release --bin tdc-vanity benchmark -- --ignored --nocapture --test-threads=1
```

The emulated builds replaced the relevant `is_x86_feature_detected!` calls
with `false`, forced AVX2 Keccak with [`backend.sh`](backend.sh) and, for the
builds without SHA-NI, set `RUSTFLAGS='--cfg sha2_backend="soft"'`.
