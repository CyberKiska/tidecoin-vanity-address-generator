# Public hashing and matching costs

After the [Keccak change](README.md), how much time does the worker
spend on each address it checks? These separate loops measure the cost
of a batch, one hash function or a rejected pattern. They exclude seed
generation, preview, winner verification and file I/O.

## Measurements

Median nanoseconds per input, December 2026. Smaller is faster.
The Xeon and M1 used the same public inputs and the same Rust 1.100.1
release configuration as the [tag comparison](README.md#reproducing-the-tag-comparison).
Each test used a temporary copy of `1aa1a8e`. The new two-vCPU Xeon
8370C Codespace ran on vCPU 1 at 99.3% idle before timing. The M1
averaged 89.9% idle before timing. Dispatch checks reported four-state
AVX-512VL and two-state ARM SHA3 respectively. The stage loops only
exercise the public data path after the preview.

| Operation | CSV label | Xeon | M1 |
| --- | --- | ---: | ---: |
| Complete script hash via current dispatch | `dispatch` | 1,217.1 | 490.3 |
| Same hash via generic SHA-256 calls | `generic` | 1,229.0 | 655.9 |
| Same generic hash with a contiguous identity | `generic_copy` | 1,233.1 | 673.9 |
| SHA-256 of the identity in two updates | `sha_stream` | 746.8 | 460.9 |
| SHA-256 with one contiguous identity | `sha_copy` | 751.1 | 474.9 |
| SHA-256 of a 22-byte redeem script | `sha_script` | 66.8 | 33.5 |
| One four-lane RIPEMD-160 call, per lane | `ripemd` | 196.1 | 72.2 |
| Prepare rotation windows, amortized | `pack` | 3.87 | 2.20 |
| Prepare windows by copying the final third | `pack_copy` | 2.75 | 1.56 |
| Four-byte address checksum | `checksums` | 141.0 | 42.3 |
| Reject ten-character prefix | `prefix` | 7.85 | 1.83 |
| Reject four-character suffix | `suffix4` | 149.9 | 45.0 |
| Reject seven-character suffix | `suffix7` | 10.27 | 5.51 |

These rows overlap. A complete script hash already includes two SHA-256
and two RIPEMD-160 evaluations. The four-character suffix matcher already
includes checksum processing. The generic SHA-256 API retains the crate's
hardware dispatch. The M1 production path pairs messages and bypasses
the two generic SHA-256 calls. The generic rows do not time those paired
calls.

[All 156 measurements](stages.csv) are retained. The Xeon complete
hash ranged from 1,216 to 2,160 ns, with the slowest value in round three.
The other five rounds were at or below 1,263 ns. Small differences between
equivalent generic and dispatched paths on x86 should be treated as noise.

## Two experiments

1. **Copy the repeated third of each rotation buffer.** The first and last
   thirds encode identical coefficients. Packing two thirds and copying
   the first into the last cut median paired setup time by 28.9% on Xeon
   and 28.6% on M1. The savings from the two stage medians were only
   1.12 and 0.65 ns per trial of a full family, respectively. Both are
   below 0.1% of the corresponding prefix trial times. Keep the current
   simpler code.
2. **Assemble the 898-byte identity before calling SHA-256.** A single
   contiguous buffer replaces the header and body updates. Comparing
   `generic_copy` with `generic` within each round gave median elapsed
   changes of +0.8% on Xeon and +2.7% on M1. Neither host showed a
   repeatable improvement. The M1's existing paired path took about 25%
   less time than the generic one for the complete script hash.

## Where to spend the next optimization effort

This plan describes `1aa1a8e`. The [16-key batches](batch16.md) carried out
its x86-64 proposals and replaced the four-lane code measured here. See
[what to try next](batch16.md#what-to-try-next) for the current list.

The largest measured cost after a preview is computing the public script
hash. To compare it with preview work, divide a billion by the
[measured prefix rate](rates.csv) to get nanoseconds per trial. Estimate
preview cost per trial by dividing a billion by the preview rate and then
by 1,024. The fixture finishes two trials short of 1,024 full families.

| Branch path | Prefix trial | Estimated preview per trial | Script hash | If hashing took 10% less time | If previews took 10% less time |
| --- | ---: | ---: | ---: | ---: | ---: |
| Xeon AVX2 | 1,888 ns | 508 ns | 1,217 ns | +6.9% | +2.8% |
| Xeon AVX-512VL | 1,709 ns | 386 ns | 1,217 ns | +7.7% | +2.3% |
| M1 ARM SHA3 | 808 ns | 304 ns | 490 ns | +6.5% | +3.9% |

The last two columns are **hypothetical throughput changes**. For trial
time T and stage time S, the rate ratio is `T / (T - 0.1 × S)` if all
other costs stay fixed. The Xeon rows use the same script-hash estimate
because the forced flags affected only the Keccak dependency. These
measurements come from separate loops and sessions. They cannot be added
to recover a CPU profile. The prefix timing includes the winning key's
verification, while the stage loops use warm buffers and no winners.

### x86-64

The [paired SHA-NI experiment](x86-sha2.md) measured the first and
third proposals below. It remains opt-in because search results varied
by pattern.

1. **Measure two independent SHA-256 streams for long public inputs.**
   The 898-byte identity alone took 747 ns per trial. The Xeon exposed
   SHA-NI, and the locked `sha2` crate already checks for SHA and SSE4.1
   at runtime. The opportunity is to overlap independent messages in
   [`Rotations::script_hashes`](../../src/protocol.rs). Compare two pairs
   against the existing four sequential hashes, with the same input
   windows and digest outputs. The [ARM experiment](../m1/sha.md) shows
   why to test long inputs separately from short scripts. Do not assume
   its scheduling result transfers to a Xeon.
2. **Inspect the existing four-lane RIPEMD-160 code generation.** Two
   calls at 196 ns per input each are a substantial part of the complete
   hash. The [array implementation](../../src/ripemd4.rs) permits LLVM
   to vectorize, even though the function is named `scalar`. Check the
   emitted instructions, register spills and transposition cost before
   writing intrinsics. Compare alternatives at four lanes first so the
   worker's cancellation and first-match semantics stay fixed.
3. **Separate short suffix work.** Rejecting `1234` cost 150 ns, close
   to the 141 ns checksum alone. A paired checksum implementation is
   worth testing if the long-message experiment succeeds. A selective
   prefix or seven-digit suffix usually avoids that work. Use a
   four-character suffix workload to evaluate it.

### ARM

The [M1 RIPEMD-160 experiment](arm-ripemd.md) compared explicit NEON
transposes with changes to padding initialization. The small constant
array change removed two calls from the compiled digest.

1. **Keep paired SHA-256 as the baseline.** The 490 ns complete hash
   already benefits from reading 13 blocks directly from the window.
   The [earlier scheduling trials](../m1/sha.md#scheduling) found little
   difference between several unrolling factors. A more focused test
   would measure the cost of serializing paired SHA-256 output and
   transposing it for four-lane NEON RIPEMD-160. Compare one conversion
   at that boundary with the current store and reload, preserving byte
   order and the existing single-key reference.
2. **Investigate the small M1 difference before tuning the queue.**
   The [paired fixed-work results](README.md#independent-runs-with-default-dispatch)
   show a small slowdown. The isolated preview times differ by roughly
   1.5 ns per trial, too little to attribute the entire difference to
   Keccak. In a separate diagnostic build, count grouped refills,
   single-stream refills and split copies on the public fixture. Compare
   cycles per completion in uninstrumented builds before changing queue
   capacity. The [earlier buffering tests](../m1/cpu/README.md) show that
   larger buffers alone gave inconsistent results.

### Checks before adopting a change

Keep CPU detection and the portable fallback. Keep the production seed
source, rejection rules, zeroization and final verification intact.
Test only public candidate hashing on alternative fast paths. Check all
lanes, unaligned inputs, first and last rotations, and the independent
65,536-hash corpus. For changes to the preview, also compare SHAKE
streams across reseeds and the ordered preview digest.

Confirm a gain with the [fixed-work and paired CLI tests](../README.md)
before changing defaults. Compare supported backends on the same host,
include both short and long suffixes, and keep complete export timings
separate from search throughput. A two-vCPU VM does not establish
scaling on a physical multicore machine.

## Reproduce the stage measurements

Use the [probe](stages.rs) only in a temporary checkout. It adds one test
and two alternative implementations under `cfg(test)`. The project builds
and release binaries do not include it. Run from the repository root with
locked dependencies available locally.

```bash
set -euo pipefail
work=$(mktemp -d)
git archive 1aa1a8e Cargo.toml Cargo.lock src tests/data | tar -xf - -C "$work"
cat benchmarks/keccak4/stages.rs >> "$work/src/protocol.rs"
cd "$work"
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER TDC_TEST_KECCAK
export CARGO_TARGET_DIR="$work/target"
cargo test --offline --locked --release --bin tdc-vanity --no-run
cargo test --offline --locked --release --bin tdc-vanity -- \
    --exact --include-ignored --nocapture --test-threads=1 \
    protocol::stage_costs::public_batches \
    protocol::tests::batches_match_single_key_hashes \
    protocol::tests::batch_hash_corpus \
    preview::keccak::tests::grouped_states_match_single_permutations
```

The test precomputes 1,024 rotations of a synthetic public input and
checks every lane against independent single-key hashing. It compares
both packing layouts byte for byte, checks the two SHA-256 input forms,
compares the checksums and verifies that the matching cases have no hits.
The separate corpus test checks another 65,536 script hashes.

Each `STAGE` row gives round, position, stage, count and elapsed nanoseconds.
Divide elapsed time by count, then take the median of six rounds. The
order alternates after one unrecorded warm-up. Each hashing or matching
sample covers 64 passes over 1,024 inputs. Packing uses 1,024 setups,
each amortized over 1,024 rotations. `black_box` keeps inputs and results
observable. The inputs stay hot in cache. The loops include benchmark
overhead and do not identify individual instruction costs.
