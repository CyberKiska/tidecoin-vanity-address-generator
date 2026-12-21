# CPU experiments after v0.2.2

The [comparison protocol](../../README.md) and [M1 environment](../README.md)
apply here. All times below are local. The component studies use temporary
benchmarks, public fixtures and the locked release profile. They help explain
the choice of implementation. Only the process comparisons include real
entropy and a durable export. Use the committed revisions to repeat the
integrated tests. The temporary prototypes are described here for comparison.

## Short searches and export

[24 shuffled rounds](short.csv) used `--workers 8 --seed 20261222 --cases
short-prefix short-suffix short-mixed`. Each row measures the cumulative
change against v0.2.2 across those three workloads.

| Local executable | Source | Throughput | 95% interval |
| --- | --- | ---: | ---: |
| `export-all` | `08f7b8a` | +10.9% | +2.9 to +20.3% |
| `numeric-tail` | `1345aa5` | +11.3% | +1.6 to +20.3% |
| `arm-tail` | `c0be9b9` | +20.8% | +12.7 to +28.2% |

The same export change reduced median start-to-exit latency for the guaranteed
prefix `T` from 27.53 to 21.58 ms on one worker and 35.54 to 27.50 ms on
eight workers ([48 rounds](export-easy.csv), order seed 20261220). Larger
searches amortize that cost. Through `arm-tail` the gain in the
[16-round main comparison](through-suffix.csv) was **3.9%** (+2.9 to +4.9%,
seed 20261223). A [three-round progress comparison](through-suffix-progress.csv)
gave +5.9% (seed 20261221). That was too little to tag the change separately.

### Where export time went

The 2,184-byte WIF takes far more work to convert than the 25-byte address.
Using 32-bit input words and base 58⁵ limbs keeps the largest intermediate
below 2⁶². [Firedancer's fixed-size Base58 implementation](https://github.com/firedancer-io/firedancer/blob/main/src/ballet/base58/fd_base58_tmpl.c)
uses this intermediate radix on much smaller inputs. Here a streaming
multiply-and-add avoids a large coefficient table. The inverse converts
back into 32-bit words with a separate symbol decoder. Any mismatch,
invalid digit or overflow fails the export.

The [export samples](exports.csv) use the public seed consisting of 48 bytes
of value 9. Each of five shuffled rounds includes one warm-up group and three
recorded groups. Group `j` times 64 rotations `719 × (64j + i) mod 1024`
through verified WIF, excluding file output and key generation. The table
shows median microseconds per export. Each WIF prototype includes the reverse
check. The integrated build also enables SHA-256 state zeroization.

| Prototype | Rotation | Verified WIF | Combined |
| --- | ---: | ---: | ---: |
| `ex-orig`, v0.2.2 | 14.2 | 7,950 | 7,966 |
| `ex-check`, grouped Base58 | 13.7 | 1,084 | 1,100 |
| `ex-ntru`, grouped plus split convolution | 13.7 | 978 | 993 |
| `ex-sign`, grouped plus signing key reuse | 13.9 | 1,053 | 1,069 |
| `ex-rotate`, grouped plus direct rotation | 5.9 | 1,098 | 1,105 |
| `ex-final`, all four | 5.9 | 944 | 951 |

The split convolution keeps the complete integer equation. Terms above
degree 511 wrap with a sign change. Removing that branch from each product
allows vectorization. Direct public rotation changed only the small rotation
component. The combined column includes timer and drop overhead.

## Postfix filter

Let `B` be the big-endian integer `65 || hash || 00000000` and `C` the
unsigned 32-bit checksum. The last d digits of the address give
`(B + C) mod 58^d`. For d ≥ 6 the modulus exceeds 2³². If
`(target - B) mod 58^d` exceeds the maximum possible checksum, no checksum
can satisfy the suffix. Seven digits suffice for an inexpensive filter
even for longer requests. A literal comparison still decides every hit.

The [filter samples](tails.csv) use 4,096 inputs formed from the first
20 bytes of SHA-256 of successive little-endian u64 values starting at
zero. Each of five shuffled rounds has four measured samples after warm-up,
each offering 100,000 batches of four hashes. The filter stops at the first
hit in a batch. Times are median ns per offered hash, excluding generation
and script hashing. Digit columns use prefixes of the string `123456789`.

| Prototype | 1 digit | 4 digits | 6 digits | 9 digits |
| --- | ---: | ---: | ---: | ---: |
| `tl-original`, 25 byte reductions | 105.4 | 90.0 | 93.5 | 93.5 |
| `tl-chunk`, short suffix in 32-bit chunks | 86.2 | 65.5 | 17.7 | 9.6 |
| `tl-wide`, short suffix by weighted words | 84.8 | 65.5 | 17.7 | 9.5 |
| `tl-low`, weighted plus low-bit precheck | 97.2 | 65.8 | 17.7 | 9.5 |
| `tl-arm-chunk`, paired SHA and chunks | 67.7 | 45.1 | 19.5 | 11.1 |
| `tl-arm`, paired SHA and weighted words | 66.3 | 44.7 | 18.9 | 10.9 |
| `tl-arm-low`, paired SHA and bit precheck | 69.2 | 43.4 | 18.6 | 11.4 |

All alternatives used ten 16-bit words for six or more digits. The final
implementation reuses these ten weights for shorter inputs too, since
58ᵈ divides 58⁷ for every d from 1 to 7. The low-bit test cost more for
very short suffixes. Running the paired checksum only when every hash
needs it avoids unnecessary work for selective prefixes.

### Sharing SHA-256 schedules across rotations

Rotations 256 apart differ in window offset by 448 bytes, or seven SHA-256
blocks. Six interior blocks have identical input words in the two messages,
although their chaining states differ. A temporary implementation processed
four such rotations in reverse order, sharing the 64-word schedule across
two states when their blocks aligned. It agreed with the CPU on all 65,536
fixture hashes. The [overlap experiment](overlap.csv) alternated both
orders for 352,000 full script hashes per sample, dropping a warm-up pair.
Across nine pairs the best version (`ol-full`, fully unrolled) took
489.8 ns/hash against 487.7 ns/hash for ordinary hashing. Shared expansion
with four groups per iteration, compiler elimination of duplicates and
a separate compression function were also slower. Even before buffering
to restore search order, sharing did not help on this CPU.

## Preview pipeline

### Sampling and transforms

The [first comparison](preview-first.csv) used five shuffled rounds of the
8,192-record preview test. Every variant had to reproduce the complete
ordered digest. The table gives median previews per second on one worker.

| Variant | Change from v0.2.2 | Previews/s |
| --- | --- | ---: |
| `pr-base` | Baseline | 2,793 |
| `pr-ntt` | Test invertibility during division using the library | 2,800 |
| `pr-norm` | Reduce absolute coefficients with bitwise OR | 2,744 |
| `pr-sample` | Separate the last parity-constrained coefficient | 2,761 |
| `pr-cmp` | Direct unsigned comparisons in the Gaussian scan | 2,618 |
| `pr-wipe` | Wipe a flat slice instead of each element | 2,809 |
| `pr-held` | Hold the scratch arrays until worker shutdown | 2,796 |
| `pr-stages` | Compile-time FFT stage widths | 2,848 |
| `pr-dense` | Fixed widths and contiguous roots per stage | 2,861 |
| `pr-mix` | Direct division, OR, separate parity, flat wipe, contiguous roots | 2,908 |
| `pr-union` | As above, strided roots and retained scratch | 2,915 |

[Four more rounds](preview-buffers.csv) tested SHAKE consumption and
permutation scheduling. A 4, 32, 128 or 511 coefficient block of queued
random words gave 2,694, 2,824, 2,794 or 2,852 previews/s respectively,
versus 2,781 for the baseline. Unrolling the Keccak loop by 2, 4, 8 or
24 rounds yielded 2,773, 2,755, 2,767 or 2,716. With `pr-mix` at 2,906,
the 511-coefficient queue reached 2,982. Combining two table scans
(2,960), adding explicit NEON (2,936) or combining NEON with unrolling
and a smaller queue (2,935) did not improve on the simpler block read.
These experiments are sensitive to scheduling. No change to the order,
quantity or distribution of random words is needed.

### Polynomial quotient

Each accepted preview needs `h = g/f` modulo 12289 and `x^512 + 1`.
The original helper checked invertibility, then transformed f again during
division. Fixed-width [Falcon butterflies](https://falcon-sign.info/impl/vrfy.c.html)
can transform f only once. The fast path uses the ordinary residue
representation, 7 as a primitive 2,048th root, and a factor of one half in
each inverse stage. The order of the Fourier bins agrees with the library.

For a chain of denominators, let `P_j` denote their product up through j
and let the empty product equal one. Store `g_j P_{j-1}` in the numerator
array. If a final product vanishes, at least one denominator was zero and
the whole preview must be discarded. Otherwise invert that product with
Fermat's theorem and walk backward. Multiplication by `1/P_j` yields
`g_j/f_j` and multiplying the inverse by `f_j` gives `1/P_{j-1}`.
Sixteen independent chains make this operation vectorizable. All array
indices, exponents and loop bounds are public.

The [quotient study](mq-variants.csv) used 1,024 sampled polynomial pairs
from the SHAKE stream for a 48-byte seed filled with `0x67`. All paths
agreed on the 32 singular cases and all 992 quotients. Timings use the
first 512 pairs per sample. The table reports median microseconds per pair
across ten rounds with rotating order after a warm-up round. The prototype
used a separate prefix-product buffer. The final version stores the scaled
numerator in place and zeroizes the remaining scratch on drop.

| Transform and division | No batching | 1 chain | 4 chains | 8 chains | 16 chains |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original library operations | 30.26 | | | | |
| Library with no repeated transform | 25.76 | | | | |
| Library transforms, batch inversion | | 14.37 | 12.05 | 11.54 | 11.37 |
| Fixed-width transforms, library division | 17.74 | | | | |
| Fixed-width transforms, batch inversion | | | 3.81 | 3.29 | 3.12 |

The [integrated preview comparison](fft-stages.csv) repeated five shuffled
rounds. v0.2.2 measured 2,777 previews/s, `bcc5b62` with the new quotient
3,016, and `7b6c097` with the shared FFT tables and fixed butterflies
3,198. The per-worker `Preview` value on this target shrank from
16,248 to 3,960 bytes. That excludes heap buffers. Each real and imaginary
bin of 36 polynomials matched the bits from the original floating-point
schedule. The acceptance threshold and sum order are unchanged.

## Combined search fixture

The [worker comparison](post-sha.csv) follows the fixed-work test in the
[guide](../../README.md). Each entry is the median of five shuffled runs,
in seconds for 1,048,574 trials through verified WIF. This fixture uses a
nine-digit suffix, so the long-suffix filter can avoid checksums. It does
not isolate paired short-suffix checksums.

| Revision | Prefix | Suffix | Mixed |
| --- | ---: | ---: | ---: |
| v0.2.2 (`pr-base`) | 0.890 | 0.973 | 0.887 |
| `08f7b8a` (`export-all`) | 0.882 | 1.011 | 0.884 |
| `1345aa5` (`numeric-tail`) | 0.884 | 0.880 | 0.880 |
| `c0be9b9` (`arm-tail`) | 0.887 | 0.881 | 0.880 |
| `bcc5b62` (`ntt`) | 0.853 | 0.851 | 0.852 |

The export-only change sped up easy searches but had a slower suffix
measurement. That revision enabled SHA-256 zeroization, including on the
public checksum path. Most long-suffix checksum calls disappear at
`1345aa5`. The [CLI results](../README.md) include startup, real entropy,
worker shutdown and durable file output.

## Repeating the complete comparison

The candidate through `7b6c097` used a provisional package version of 0.2.3.
Its benchmark label here is `cpu-fft` to distinguish it from any subsequent
tag. The measured executable had SHA-256
`d9e6c0da4d8781b5ea6ff1b4ceeea0497bbed6f2eb739c7fa5d08c214ab761b8`.
These are changes from v0.2.2 on eight workers.

| Series | Prefix | Suffix | Mixed | Combined | 95% interval |
| --- | ---: | ---: | ---: | ---: | ---: |
| Complete, first 16 rounds | +3.6% | +13.2% | +8.9% | +8.5% | +6.4 to +11.6% |
| Complete, 40 new rounds | +6.8% | +11.6% | +4.8% | +7.7% | +6.4 to +9.0% |
| Complete, all 56 rounds | +4.0% | +11.5% | +5.3% | **+6.9%** | +5.3 to +8.7% |
| Sustained, six rounds | +3.4% | +16.1% | +8.4% | +9.2% | +5.7 to +14.3% |

The [complete samples](fft-complete.csv) use shuffle seed 20261224 for
rounds 1–16 and 20261225 for 17–56. The extra run followed a borderline
first result. Pooling sums all trials and all times before dividing.
Because the amount of work and the baseline speed varied between runs, a
pooled rate ratio can fall outside the two individual ratios. Neither the
replication nor the pooled gain reached 8%. The same source was later tagged v0.2.3.

[Two-report sustained searches](fft-steady.csv) and [48 easy rounds](fft-easy.csv)
used seed 20261224. Median time for the guaranteed prefix fell from 30.00
to 22.53 ms on one worker and from 37.29 to 30.50 ms on eight workers.
The candidate also passed both Core 1.0.1 wallet modes, the two
[full keygen comparisons](../../README.md#comparing-full-key-generation-with-core),
the default, scalar, portable and mixed Arm configurations and the x86-64
macOS suite under Rosetta.
