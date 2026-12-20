# Reproducing a performance comparison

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
  production seed source. The fixture comes from v0.2.0 and is only available
  under `cfg(test)`.
- The [correctness suite](../README.md#verification) and both Core wallet
  checks exercise export separately. A faster digest or a shorter random
  search alone does not qualify a build for a performance tag.
