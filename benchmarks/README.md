# Reproducing a performance comparison

The [native Keccak comparison](keccak4/README.md) measures AVX2 and
AVX-512VL on the same Xeon and ARM SHA3 on an Apple M1. It includes a
common test fixture for revisions with different preview timers. The later
[16-key batch study](keccak4/batch16.md) covers SIMD hashing on both CPUs.

Use the same computer, compiler, dependencies and power settings for each pair.
Keep the machine free of other CPU-intensive work. Record OS and CPU, Rust and
LLVM versions, build flags, executable digests and sample order. The [earlier
four-way RIPEMD-160 study](ripemd4.md) includes the original five-second CLI
measurements and separate digest timings.

## Complete searches

Run from a local checkout. Each process uses fresh OS entropy. Benchmarks
generate **disposable plaintext spending keys** under private temporary
directories. Choose trusted local storage, keep it out of backups, and never
fund a test address. Do not log the child streams. The script records counts
and timings, checks the exported address and Unix mode and removes the file.
An interrupted run can leave a temporary directory behind.

```sh
set -eu
work=$(mktemp -d)
export TMPDIR="$work"
for tag in v0.2.0 v0.2.1; do
    mkdir "$work/$tag-src"
    git archive "$tag" | tar -x -C "$work/$tag-src"
    (cd "$work/$tag-src" && cargo build --release --locked --offline)
    cp "$work/$tag-src/target/release/tdc-vanity" "$work/$tag"
done
python3 benchmarks/cli.py "$work/v0.2.0" "$work/v0.2.1" --rounds 16 > "$work/complete.csv"
python3 benchmarks/compare.py "$work/complete.csv" v0.2.0 v0.2.1
```

The POSIX example assumes the locked crates are already cached. The Python
scripts also accept separately built binaries, including Windows executables.
Use different file names. Run one benchmark at a time. The order seed controls
only the shuffle of workloads and adjacent processes within each round.

| Workload | Prefix | Postfix | Estimated trials per hit |
| --- | --- | --- | ---: |
| Prefix | `TDe12` | | 4.55 million |
| Suffix | | `1234` | 11.32 million |
| Mixed | `TDe` | `12` | 4.55 million |
| Short prefix | `TDe1` | | 78,500 |
| Short suffix | | `123` | 195,112 |
| Short mixed | `TDe` | `1` | 78,500 |
| Easy | `T` | | 1 |

Time starts before spawning the process and ends on exit. It includes startup,
OS randomness, previews, matching, solver retries, verification, WIF encoding,
file and directory sync where supported, and worker shutdown. Trial counts are
the miner's final counts across all workers. Related candidates from a
rejected preview can contribute to the count. The rate measures search work
through a completed export, not independent wallet keys per second.

An individual match can take much longer or less time than average. For each
selective pattern we divide total trials by total wall time across all rounds.
We give the three workloads equal weight using the geometric mean of the
candidate-to-baseline rate ratios. The interval resamples whole paired rounds
5,000 times and reports the middle 95% of those estimates. It describes
variation in this run. It cannot account for differences between machines,
thermal trends or changes in workload. Easy searches report median wall time
separately because workers race to complete a nearly immediate hit.

Use `--cases short-prefix short-suffix short-mixed` to compare complete
searches on releases with very different rates, including v0.1.1. Keep this
series separate from the default three workloads. Fixed costs such as export
and process startup account for more of the wall time in short searches.

## Independent checks

```sh
python3 benchmarks/cli.py "$work/v0.2.0" "$work/v0.2.1" --reports 2 --rounds 6 > "$work/steady.csv"
python3 benchmarks/compare.py "$work/steady.csv" v0.2.0 v0.2.1
python3 benchmarks/cli.py "$work/v0.2.0" "$work/v0.2.1" --cases easy --workers 1 8 --rounds 48 > "$work/easy.csv"
python3 benchmarks/compare.py "$work/easy.csv" v0.2.0 v0.2.1
cargo test --release --locked --bin tdc-vanity fixed_work_search -- --ignored --nocapture --test-threads=1
```

- With `--reports N` on POSIX the script stops a long search after N five-second
  intervals. Prefix `TDe1234567`, suffix `123456789` and combined
  `TDe12` / `12345` exercise the search loop without a successful export.
  The comparison uses wall time through the last progress line. The CSV also
  keeps the miner's own cumulative rate. Use `--workers 1` to isolate a single
  worker. A single worker can still migrate between cores.
- The ignored Rust test searches the same public sequence to trial 1,048,574
  for all three patterns. It checks the first hit, count, address, public-key
  digest and verified WIF path. It excludes process startup, file I/O and the
  production seed source. The target comes from v0.2.0. The bundled test
  is available from v0.2.1 under `cfg(test)`.
- The [correctness suite](../README.md#verification) and both Core wallet
  checks exercise export separately. A faster digest or a shorter random
  search alone does not qualify a build for a performance tag.

## Preview throughput

```sh
cargo test --release --locked --bin tdc-vanity preview_mapping_benchmark -- --ignored --nocapture --test-threads=1
```

The benchmark prepares the SHA-384 seed sequence and output storage first.
It times 8,192 calls to the preview pipeline, including saving each result.
The timer stops before collecting any remaining early seeds, restoring
seed order and checking the v0.2.3 digest. The fixture allows up to 64
extra completions and rejects duplicate or missing seeds.

The first measurement uses the selected backend and reports its name and
slot count. With parallel Keccak a second measurement uses two slots with
separate permutations from the same crate. This comparison includes the
cost of scheduling and queueing. Software Keccak already uses separate
permutations, so it runs once.

For comparisons across revisions, run `fixed_work_search` in each build
and the paired CLI workloads above. The v0.2.3 preview timer includes
fixture generation and digest work, so its rates use a different basis.

## Comparing full key generation with Core

The [test probe](core-keygen.rs) compares both serialized keys byte for byte
and checks the full integer NTRU equation. It takes the first 2,048 seeds
of the public sequence in the worker fixture, in seed order. It also pins the
digest of the **full** public keys and the count of preview disagreements.
The 34 disagreements on this corpus must be discarded by the worker. They
are distinct from a disagreement between the two full generators, which
fails the test. A finite corpus cannot establish equality for every seed.

Use a verified [Core v1.0.1 source tree](https://github.com/tidecoin/tidecoin/tree/e4d42b37913c7cfc89e507130724e90dff466328/src/pq)
and the wrapper from the locked `tide-fn-dsa-kgen` 0.5.0 crate. Set `CORE`
to the former and `KGEN` to the latter, both absolute paths. Run the
following in Bash from the repository root. The temporary copy keeps the
C code and its FFI outside the normal build and tests.

```bash
set -eu
probe=$(mktemp -d)
cp -R src tests Cargo.toml Cargo.lock "$probe/"
cat benchmarks/core-keygen.rs >> "$probe/src/protocol.rs"
(
    cd "$probe"
    mkdir oracle
    cd oracle
    cp -R "$CORE/src/pq/falcon-512" .
    cp "$CORE/src/pq/"{fips202.c,fips202.h,cleanse.h} .
    cp "$KGEN/tests/pqclean_ref/"{pqclean_ref.h,oracle_512.c} .
    cc -std=c99 -O2 -I. -c fips202.c falcon-512/{codec,fft,fpr,keygen,rng,vrfy}.c oracle_512.c
    ar rcs libcoreoracle.a ./*.o
    cd ..
    cat > build.rs <<'RS'
fn main() {
    println!("cargo::rustc-link-search=native={}/oracle", env!("CARGO_MANIFEST_DIR"));
    println!("cargo::rustc-link-lib=static=coreoracle");
}
RS
    cargo test --offline --locked --release --bin tdc-vanity protocol::core_keygen::differential -- --exact
)
```

An alternative is to use the crate's own reference implementation. In a
fresh copy, append the same probe and skip the C compilation and `build.rs`
steps. Add `--features tide-fn-dsa-kgen/pqclean-ref` before the test name.
Both checks passed on the M1 for the CPU changes through `7b6c097`.
