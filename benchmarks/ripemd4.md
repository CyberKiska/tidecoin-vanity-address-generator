# Four-way RIPEMD-160 verification

The code now hashes [16 keys per batch](keccak4/batch16.md). This page keeps the original four-lane measurements.

These measurements cover a local change to [v0.2.0](https://github.com/CyberKiska/tidecoin-vanity-address-generator/commit/ed9f03ef23befc07463acfd78a2c156f43b0b094) on 17 December 2026. The published release and Git tag were left intact. See [search performance](../README.md#search-performance) for the results and [verification](../README.md#verification) for the test commands.

## Measurements

The test host was an eight-core Apple M1 running macOS 27.2.1. Local builds used Rust 1.100.1 and the locked release profile with thin LTO and one codegen unit. No target CPU or fast-math flags were added. Each of the following files contains only numeric measurements and public test parameters.

- [CLI samples](ripemd4-m1.csv) record the first progress report of each process, in execution order. Each round shuffled the four builds, two patterns and two worker counts together using Python's `random.Random(20261217)`. This randomness controls benchmark order only. The miner uses its usual OS entropy. The process was stopped after recording the candidate count and rate in candidates/s. No trial produced a key file.
- [Digest samples](ripemd4-m1-digest.csv) cover five single-thread runs of the ignored `ripemd4::tests::digest_benchmark` test. Each backend hashes the same one million 32-byte inputs using a compiler optimization barrier. The test checks all outputs against RustCrypto before timing. The dispatch path used NEON on this host. Disassembly confirmed four-lane additions and vector shifts. The scalar build used ordinary integer instructions in the compression routine.

| CLI label | Build | Executable SHA-256 |
| --- | --- | --- |
| published | [Published v0.2.0](https://github.com/CyberKiska/tidecoin-vanity-address-generator/releases/tag/v0.2.0), macOS arm64 | `45ad15f33205c3df678a417de14aad2d58d4f45f6bbd66c86c41f2b9b9c55848` |
| tag | Clean v0.2.0 source, default features | `3a8d17281c3daa6b63dc35bd860ab2f586cde74b23429e4845ee2121e0e74985` |
| scalar | Changed source, `--no-default-features --features arm-sha3` | `ba07e35fa856f26cec634c0b6fa7af113395b3dad3afe773d37df9cd5a19816d` |
| neon | Changed source, default features | `2e3a2a9afaf0739f06814db11ee048155eef04658b67e2e1d699da4bced97eda` |

These checksums identify the measured files. Paths, compilers, and macOS signing metadata can affect locally rebuilt files. The portable configuration also disables the accelerated SHA backends in the test command, so it was tested for correctness separately from the timing comparison.

## Internal checks

- All three configurations passed 30 unit and 9 CLI tests in release mode. The default and portable CI jobs include the long checks. Each compares 65,536 script hashes with the reference implementation. For each of two base seeds, the suite exports, signs, verifies and decodes the WIF at all 1,024 offsets. The expected digests came from the original single-key path.
- An additional test-only comparison used the locked key generator's `pqclean-ref` C implementation. For 2,048 previews from SHA-384 of consecutive little-endian 64-bit counters starting at zero, both full generators returned identical public and private bytes for each submitted seed. All integer NTRU checks passed. The SHA-256 digest of the ordered full public keys was `edf5133aea9da57ccc669244c9ea1aa85c2ee35c3cf5cc56df73465a524d77c4`. In 34 cases the preview differed from full generation. Search discards a mismatching family. The C comparison was confined to a temporary test build.
- [Core 1.0.1](https://github.com/tidecoin/tidecoin/releases/tag/v1.0.1) passed eight wallet runs. Default, scalar, portable and an assertion-only default build requiring an offset of at least four each ran under both signature-rule settings. The unmodified WIF reproduced the mainnet address offline. Only the network byte and checksum changed for regtest. The reloaded wallet signed a spend of the expected script, and the node admitted and confirmed that transaction.
- Formatting, Clippy, Rust 1.88 type checking, and checks for x86-64 and AArch64 on Windows MSVC, Linux GNU and Linux musl passed. Native execution was macOS arm64 only. An offline build from the 3,025-entry source ZIP assembled using the release helper's allowlist and vendored crates passed the script-hash corpus. This was a local rebuild with Rust 1.100.1. The release workflow pins 1.100.0.
- The dependency lockfile was unchanged. Cargo-deny 0.19.5 reported no advisories using [RustSec on 16 December](https://github.com/RustSec/advisory-db/tree/6ec1da012ca7d3ca50dbd106194d42cbf6d84f3b). The owner mode, inherited ACL and ownership-disabled volume checks passed. Switching to the optional second Unix identity was unavailable.

The batch routine processes public-key and script digests. Export uses the original RustCrypto path and derives the public key from the secret. This detects a mismatched winner. A startup check exercises all lanes before search, but cannot rule out every missed match or hardware fault. The [rotation review](../README.md#search-and-key-handling) separates the algebra and observed interoperability from the unresolved distribution and side-channel questions.
