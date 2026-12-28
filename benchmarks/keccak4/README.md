# Keccak on x86-64 and ARM

On the Xeon, the four-state AVX-512VL backend ran the prefix search
**10.5% faster than AVX2**. The two rounds gave +10.1% and +10.8%.
The result supports the existing backend preference on this CPU.
On the M1, the old and new implementations both process two states.
Their prefix rates differed by less than 1%.

The [public hashing and matching measurements](stages.md) break down
the work after each preview and test two changes to data copying.
The search now hashes [16 keys per batch](batch16.md), which changed these
rates and made previews about half of the work on the Xeon.

## Tag comparison

One worker, December 2026. Each rate divides total work by the sum of
two timed intervals. Round two ran the builds in reverse order. All 30
samples are included. [Raw timings and order](tags.csv) · [Rates, commits
and backends](rates.csv)

| Revision | Xeon trials/s | Xeon previews/s | M1 trials/s | M1 previews/s |
| --- | ---: | ---: | ---: | ---: |
| v0.1.0 | 794 | 777 | 2,663 | 2,810 |
| v0.1.1 | 757 | 783 | 2,631 | 2,779 |
| v0.2.0 | 394,474 | 807 | 765,147 | 2,818 |
| v0.2.1 | 398,440 | 806 | 979,141 | 2,809 |
| v0.2.2 | 409,496 | 779 | 1,164,553 | 2,818 |
| v0.2.3 | 388,005 | 823 | 1,245,991 | 3,233 |
| `1aa1a8e` AVX2 | 529,786 | 1,922 | — | — |
| `1aa1a8e` AVX-512VL | 585,155 | 2,530 | — | — |
| `1aa1a8e` ARM SHA3 | — | — | 1,237,271 | 3,217 |

The v0.2.1 and v0.2.2 names refer to local tags. Use the commit IDs in
the rates file if those refs are unavailable. The six tags each used
their default backend, separate states on x86-64 and two-state SHA3 on
the M1. Only the two x86-64 builds of `1aa1a8e` forced a backend.

**Search.** The timer covers a ten-character prefix search through
verified WIF encoding in memory. It includes full regeneration and
checking the winner. It excludes process startup, production seed
entropy and disk I/O. The v0.1 workers test one address per preview and
stop at the 1,024th address. The v0.2 workers test up to 1,024 rotations
per preview and stop at the same target on trial 1,048,574. Much of the
jump from v0.1 to v0.2 comes from this change in work per seed.

**Preview.** The same [test fixture](fixture.rs) times 1,024 completions
per build using the public SHA-384 seed sequence. It prepares inputs and
output storage before the timer and checks the seed-ordered digest after
it stops. The two- and four-slot pipelines can finish seeds in different
orders. All runs agreed on the full mapping and on the winning public key
within each search series. The published fixture also asserts the recorded
digests. No WIF was written.

**Uncertainty.** The Xeon v0.2.3 search took 2.859 and 2.546 seconds.
Compared with that baseline, the AVX2 gains were 44.8% and 28.3%,
and the AVX-512VL gains were 59.3% and 42.3%. The pooled gains were
36.5% and 50.8%. Treat the sizes as estimates from one VM. Two rounds
cannot resolve small changes or establish the best backend on other CPUs.
A later five-round series with automatic dispatch measured +42.5% for
`b75dd9b`, which has the same Keccak code ([samples](batch16.csv)).

## Independent runs with default dispatch

The standard [fixed-work test](../README.md#independent-checks) uses
prefix, suffix and mixed patterns. Each hits on trial 1,048,574. Add
the three elapsed times for each build within each round. Round zero
was warm-up in both series.

- **Xeon, 28 December.** Automatic dispatch selected four-state AVX-512VL.
  The [two measured pairs](xeon-fixed.csv) gave 394,573 → 579,556 trials/s
  pooled over all patterns, a **46.9% gain**. In a separate
  [8,192-completion test](xeon-preview.csv), the same branch binary averaged
  2,561 previews/s with grouped states and 1,150 with separate states.
  This comparison includes queueing and scheduling. The separate-state
  measurement uses the new crate and differs from the v0.2.3 baseline.
- **M1, 23 December.** The median paired change in elapsed time across
  [12 measured pairs](m1-fixed.csv) was **+0.61%**. The branch took
  longer in 11 pairs. The [eight-worker CLI runs](m1-complete.csv)
  gave **−1.9%** throughput over 16 rounds (paired bootstrap 95% interval
  −4.7% to −0.1%). The four-digit suffix accounted for most of the gap.
  Random hits gave v0.2.3 274 million trials and the branch 126 million
  to amortize the same number of exports. In a [separate comparison](m1-suffix.csv)
  using a nine-digit suffix and the first five-second progress report,
  the change was −0.7% (−2.6% to +1.2%). That run omits successful export
  and uses a different checksum filter.

Recalculate the CLI summaries from the repository root with
`python3 benchmarks/compare.py benchmarks/keccak4/m1-complete.csv v0.2.3 1aa1a8e`
and repeat with `m1-suffix.csv`. See the [CLI methodology](../README.md#complete-searches)
for workload weighting and interval calculation.

## Reproducing the tag comparison

Both hosts used Rust 1.100.1, the committed lockfile from each revision
and the default release profile (thin LTO, one codegen unit). The Linux
GNU build used LLVM 23.1.5 in a two-vCPU GitHub Codespace on an Intel
Xeon Platinum 8370C. Tests were pinned to vCPU 0 after a 99% idle sample.
The Apple M1 used macOS 27.2.1 and Homebrew LLVM 23.1.7 without pinning,
after an 89.5% idle sample. Compare builds within a host.

From the repository root, use a fresh temporary directory for each build.
These commands need a Git checkout containing the requested commits.
The source ZIP includes the measurements and probes without Git history.
With dependencies cached, this Bash example runs the default path. Set
`ref` to a tag or commit from the table. On Linux, use the same available
vCPU for all timed processes, for example by prefixing the final Cargo
command with `taskset -c 0`.

```bash
set -euo pipefail
root=$PWD
ref=1aa1a8e
work=$(mktemp -d)
git archive "$ref" Cargo.toml Cargo.lock src tests/data | tar -xf - -C "$work"
cat benchmarks/keccak4/fixture.rs >> "$work/src/main.rs"
cd "$work"
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER TDC_TEST_KECCAK
export CARGO_TARGET_DIR="$work/target"
cargo test --offline --locked --release --bin tdc-vanity --no-run
cargo test --offline --locked --release --bin tdc-vanity -- compare_public_fixture --exact --nocapture --test-threads=1
```

The `SAMPLE` fields are preview nanoseconds, search nanoseconds, trial
count, mapping digest and winning public-key digest. Compile all builds
before collecting timings. Run the commands serially on an idle machine.

For a forced branch build, insert the following before the first Cargo
command. Only run on a CPU with all required features. The
[compiler wrapper](backend.sh) changes the `keccak` crate alone.
Use a different empty target directory for each backend because Cargo
can reuse artifacts across wrapper environment changes.

```bash
# avx2 requires AVX2, BMI1 and BMI2. avx512 requires AVX2, AVX-512F and AVX-512VL.
export TDC_FORCE=avx2
export TDC_TEST_KECCAK="$TDC_FORCE"
export RUSTC_WRAPPER="$root/benchmarks/keccak4/backend.sh"
cargo test --offline --locked --release --bin tdc-vanity -- preview::keccak::tests::grouped_states_match_single_permutations --exact --nocapture
```

Repeat with `TDC_FORCE=avx512`. Check the backend name as well as the
width. Both x86 backends use four states. The AVX-512VL implementation
also uses AVX2 instructions. Keep forced builds confined to tests.
