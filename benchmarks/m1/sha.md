# SHA-256 experiments on the Apple M1

Only two bytes are common to all the 898-byte inputs. A SHA-256 block needs
64 bytes, and each block depends on the previous state. There is no full
shared block to cache. Independent rotations do allow the processor to work
on a second hash during the first hash's dependencies. See the
[Arm64 Linux interleaving study](https://lists.infradead.org/pipermail/linux-arm-kernel/2025-September/1062899.html)
for the same scheduling idea on other CPUs. The Rust code uses
[Arm SHA-256 intrinsics](https://doc.rust-lang.org/core/arch/aarch64/fn.vsha256hq_u32.html)
with the constants, schedule and padding from
[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final).

## Public identity digest

The [input timings](sha-inputs.csv) give median nanoseconds per 898-byte
identity over seven timed rounds, 150,000 identities per case per round.
A warm-up round was discarded. The input varied by lane. Each temporary
benchmark checked the result against RustCrypto and used `black_box` on
inputs and outputs. These are SHA-256 timings only.

| Prototype | 1 message | 2 messages | 4 messages |
| --- | ---: | ---: | ---: |
| RustCrypto streaming API (`sha2`) | 459 | 460 | 461 |
| Copy and pad, RustCrypto `compress256` (`raw`) | 481 | 475 | 477 |
| Copy and pad, unrolled intrinsics (`arm`) | 487 | 361 | 361 |
| Copy and pad, grouped rounds (`roll`) | 490 | 385 | 368 |
| Borrow 13 blocks, unrolled (`split`) | 440 | 308 | 317 |
| Borrow 13 blocks, grouped (`rollsplit`) | 438 | 315 | 322 |

In the first two rows, a group of two or four calls still runs sequentially.
Interleaving two hashes while reading directly from the window captured most
of the gain. Four simultaneous messages require many more live vectors.

## Search and export

The [fixed-work timings](sha-search.csv) use the test fixture described in
the [benchmark guide](../README.md). Each row below is the median of five
shuffled runs, in seconds for 1,048,574 trials and a verified WIF. The test
compares the same key and address in all variants. Every experimental build
also passed the 65,536-hash differential test.

| Prototype | Prefix | Suffix | Mixed |
| --- | ---: | ---: | ---: |
| v0.2.1 | 1.078 | 1.239 | 1.085 |
| Borrow windows (`borrow`) | 1.060 | 1.155 | 1.092 |
| Borrow and pair 22-byte scripts (`scripts`) | 1.059 | 1.154 | 1.054 |
| Borrow and pair 898-byte identities (`keys`) | 0.954 | 1.005 | 0.939 |
| Borrow and pair both (`both`) | 0.940 | 1.003 | 0.939 |

The large gain came from pairing the long messages. Pairing the short
messages uses the same compression routine. Its small incremental effect
is difficult to separate from measurement noise.

## Scheduling

Disassembly showed repeated register moves in the loop over the 16 groups
of four SHA-256 rounds. I tested eight versions of the paired compression
loop with both message sizes. For each variant the [round timings](sha-rounds.csv)
record four shuffled runs of five timed samples after warm-up, each covering
600,000 full script hashes over the 1,024 windows of a single public fixture.
Each version was rebuilt separately and its executable hash checked. The
first run overlapped the tail of an x86 compatibility test, so use the
small differences here only to guide implementation choices.

| Variant | Description | Median ns per script hash |
| --- | --- | ---: |
| `loop` | One group per iteration | 498 |
| `round4` | Four groups per iteration | 488 |
| `round16` | All 16 groups explicit | 487 |
| `noinline` | All 16 explicit, one shared key loop | 489 |
| `flat` | Four groups per iteration, one shared key loop | 488 |
| `straight` | Allow schedule expansion through the final group | 496 |
| `round3` | Three iterations of four groups, explicit last four | 500 |
| `compact` | Keep the compression function out of line | 513 |

The selected variant, `flat`, expresses one full turn of the four-vector
schedule per iteration and shares the key loop across both pairs. The
[CLI comparisons](README.md) measure the actual optimized executable.
