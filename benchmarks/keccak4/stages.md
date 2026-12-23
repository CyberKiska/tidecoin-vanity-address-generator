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
