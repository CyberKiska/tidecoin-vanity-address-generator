# Paired SHA-256 on x86-64

The search now hashes [16 keys per batch](batch16.md) and prefers AVX-512
to this path. The option only affects CPUs with SHA-NI and no AVX-512BW. In
the batch study it was 5.8% slower than RustCrypto on an emulated CPU of that
kind. An Ice Lake Xeon is a poor test for it: a similar Linux kernel routine
gained [about 4% there and 98% on Zen 4](https://lists.infradead.org/pipermail/linux-arm-kernel/2024-May/926384.html).
The measurements below describe the earlier four-key batches.

**Keep this opt-in.** On a Xeon Platinum 8370C the public script hash took
5.4% less time and a four-character suffix rejection took 28.6% less time.
The overall search rate changed by only +0.4%. The two paired runs gave
opposite answers for the combined workload.

## What changed

The locked RustCrypto backend already uses SHA-NI on this CPU. With
`--features x86-sha2`, the [x86 implementation](../../src/protocol/batch_sha2/x86.rs)
interleaves rounds for two independent inputs. It keeps each state in
the layout used by SHA256RNDS2 across all 15 blocks of an identity.
Both architectures share [block assembly and padding](../../src/protocol/batch_sha2.rs).
The middle 13 blocks come directly from each public rotation window.

Pairing covers the public identity, redeem script and batched address
checksums. The search still consumes four rotations in order. Runtime
checks require SHA and SSSE3. The default x86 build, CPUs missing either
extension and builds with `portable` take the existing RustCrypto path.
Single-key verification and export are unchanged.

## Results

Median nanoseconds per input over six rounds of the [stage probe](stages.md#reproduce-the-stage-measurements).
Lower is faster. The generic control uses RustCrypto in both binaries.
The four-character suffix row includes the checksum. [All stage samples](x86-stages.csv)
include the unmodified controls.

| Operation | CSV label | Default | Paired |
| --- | --- | ---: | ---: |
| Public script hash | `dispatch` | 1,219.7 | 1,153.9 |
| Generic control | `generic` | 1,224.0 | 1,211.7 |
| Batched address checksum | `checksums` | 127.3 | 96.5 |
| Reject four-character suffix | `suffix4` | 145.0 | 103.5 |
| Reject seven-character suffix | `suffix7` | 10.4 | 11.0 |

For [fixed work](x86-fixed.csv), rates divide equal trial counts by
total elapsed time across both runs. Higher is faster. Each pattern
reaches the same verified export on trial 1,048,574.

| Search | Default trials/s | Paired trials/s | Change |
| --- | ---: | ---: | ---: |
| Ten-character prefix | 573,663 | 561,423 | −2.1% |
| Nine-character suffix | 555,839 | 592,451 | +6.6% |
| Mixed | 576,377 | 559,787 | −2.9% |
| All three | 568,479 | 570,832 | +0.4% |

The combined paired differences were +1.6% and −0.8%. Each pattern ran
in the same position within a search run. The nine-character suffix
normally rejects candidates before hashing a checksum. It cannot establish
the benefit of the four-character case. Before changing defaults, repeat
with shuffled pattern order, complete short-suffix searches and another
CPU family.

## Reproduction

In December 2026 a two-vCPU Linux Codespace averaged 89.0% idle over
two seconds before timing. Tests ran on vCPU 0, one worker, Rust 1.100.1
and the locked release profile. Both builds selected four-state AVX-512VL
Keccak automatically. The baseline was `2145ba5`. The candidate added
the paired implementation to that revision. To repeat this comparison
use the commit adding this experiment for `candidate`.

Follow the [stage probe instructions](stages.md#reproduce-the-stage-measurements)
in separate directories, substituting these revisions for `1aa1a8e`.
Append the same `stages.rs` to both before building. Add
`--features x86-sha2` to the candidate Cargo commands only. Save a copy
of each test executable printed by `cargo test --no-run` as `default`
and `candidate`. On a SHA-NI and SSSE3 host, run the stage checks once
for the candidate and then once for the baseline. Require the paired
test to print `PASS`. Replace CPU 0 with one allowed CPU if needed.

```bash
set -euo pipefail
taskset -c 0 ./candidate --nocapture paired_keys_match_sha256_at_every_alignment
for build in default candidate candidate default; do
    taskset -c 0 "./$build" --exact --ignored --nocapture --test-threads=1 tests::fixed_work_search
done
```

Both builds passed the rotation and 65,536-hash corpus checks, including
the recorded ordered digest and single-key checksum comparisons. The
paired path also matched RustCrypto for both lane orders at all 16 input
alignments. The stage probe checks its inputs outside the timed loops.
Fixed work includes verified export in memory and excludes writing a file.
