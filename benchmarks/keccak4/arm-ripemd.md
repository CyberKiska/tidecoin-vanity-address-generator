# RIPEMD-160 input preparation on Apple M1

Later work [interleaves four NEON batches](batch16.md) and takes 34 ns per
input. This page describes the single four-lane batch.

**Use constant padding arrays.** In the original release build, the
compiler generated two calls to `_memset_pattern16` to set the padding
and bit length across four lanes. Expressing those two arrays as
`const` blocks in [the shared block builder](../../src/ripemd4.rs)
removed both calls and reduced the stack frame of the NEON digest from
352 to 80 bytes. The change adds no unsafe operations. The original
and revised Rust source produced identical standalone Linux x86-64
assembly at each of the baseline, v3 and v4 CPU levels.

## Results

Median nanoseconds per input on an eight-core M1, December 2026.
Lower is faster. [All samples](m1-ripemd.csv) include warm-up round zero,
which is excluded from the medians. The combined result takes the
mean across the three patterns in each round, then the median across
rounds.

| Workload | Original | Constant arrays | Measured rounds |
| --- | ---: | ---: | ---: |
| RIPEMD-160, one 32-byte input | 70.302 | 69.700 | 8 |
| Full public script hash | 475.767 | 475.467 | 16 |
| Verified prefix search | 792.919 | 789.260 | 6 |
| Verified suffix search | 790.436 | 788.447 | 6 |
| Verified mixed search | 789.894 | 788.657 | 6 |
| All three searches combined | 791.085 | 788.713 | 6 |

The ratio of medians gives a 0.86% throughput gain for RIPEMD-160,
with seven wins in eight pairs. The combined search rate improved
by 0.30% with four wins in six pairs. Paired changes ranged from
−0.29% to +2.09%. The search result is within observed variation.

Two other approaches were screened in the public script hash loop.
Setting the padding separately in each lane (`perlane`) took 476.175 ns.
An [explicit NEON transpose](arm-transpose.patch) on input and output
(`trans`) took 473.867 ns. The 0.40% improvement over the original at
this stage gave little reason to add more unsafe loads and stores. The
patch is for reproduction only. One original sample in round 12 took
1,546.57 ns. It remains in the data.

## Reproduction

Each build started from `2145ba5`, independent of the [x86 experiment](x86-sha2.md).
All used Rust 1.100.1 with Homebrew LLVM 23.1.7, default features and
the locked release profile. Average idle was 89.72% before the hashing
tests and 87.89% before fixed work. The macOS scheduler chose the core.

Use a temporary checkout for each variant. Run from the repository
root with the dependencies cached. Use the same probe for every build.

```bash
set -euo pipefail
work=$(mktemp -d)
for build in base constval trans perlane; do
    mkdir "$work/$build"
    git archive 2145ba5 Cargo.toml Cargo.lock src tests/data | tar -xf - -C "$work/$build"
    cat benchmarks/keccak4/arm-hash.rs >> "$work/$build/src/protocol.rs"
done
cp src/ripemd4.rs "$work/constval/src/ripemd4.rs"
git -C "$work/trans" apply "$PWD/benchmarks/keccak4/arm-transpose.patch"
```

In the `perlane` copy of `src/ripemd4.rs`, replace the assignments after
the outer loop in `block` with `words[8][lane] = 0x80;` and
`words[14][lane] = 256;` inside that loop. In each temporary directory,
build once with `cargo test --offline --release --locked --bin tdc-vanity --no-run`.
For each test use the printed executable and
`--exact --include-ignored --nocapture --test-threads=1` followed by
the test name. Run only one executable at a time in the recorded order.

- [`protocol::arm_script_cost`](arm-hash.rs) checks all 1,024 rotations
  against single-key hashing, then times 196,608 public script hashes.
  Divide the elapsed nanoseconds by the printed count. The four builds
  rotate through all positions in the `dispatch` rows.
- `ripemd4::tests::digest_benchmark` checks the reference digest and
  times one million inputs per backend. Divide one billion by the
  reported dispatch rate to obtain the `ripemd` rows.
- `tests::fixed_work_search` checks the winning address, public key and
  verified export after 1,048,574 trials per pattern. Divide the elapsed
  nanoseconds by this trial count. The digest and search tests alternate
  `base` and `constval` order.

All four variants passed the rotation, 65,536-hash corpus, paired SHA-256
alignment, NEON lane, known-answer and Keccak dispatch checks. The
integrated release test binary retained the 80-byte frame and contained
no calls in the NEON digest.
