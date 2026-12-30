# tdc-vanity

A parallel Rust CLI for mining Tidecoin mainnet `T…` addresses. It searches for a Falcon-512 key whose P2SH-wrapped witness-v0 key-hash address matches the requested text. Each invocation stops after saving one match.

Version 0.2 is experimental. It searches up to 1,024 related public keys per seed and exports one verified winner. Version 0.1.1 draws a separate seed for each candidate. See [Search and key handling](#search-and-key-handling) for the rotation argument, its limits and the checks performed before export.

## Build and run

Use a stable Rust toolchain and Cargo. The first build downloads the dependencies pinned in `Cargo.lock`. The executable works offline.

```sh
cargo build --release --locked
./target/release/tdc-vanity --prefix=TD --postfix=7 --out=match.wif
```

For a source build on Windows, the executable is `target\release\tdc-vanity.exe`. When signed release archives are published, choose the ZIP for your OS and architecture and look for the executable under `bin/`. The Linux executable is statically linked with musl. Each release also publishes the corresponding source as `tdc-vanity-vX.Y.Z-source.zip` on the same page. Follow the [release verification instructions](RELEASING.md) before running a downloaded binary. Releases are not notarized; on macOS, remove the quarantine attribute from the verified executable only, as described there. Choose an existing private directory and a new filename for each run.

| Option | Behavior |
| --- | --- |
| `--prefix=<PREFIX>` | Exact, case-sensitive start of the displayed address, including the initial `T`. |
| `--postfix=<POSTFIX>` | Exact, case-sensitive end of the address, including its checksum characters. |
| `--workers=<NUMBER_OF_THREADS>` | Positive integer. Defaults to the logical CPU count available to the process. |
| `--out=<DESTINATION>` | Required. Saves one line in the historical `address:WIF` format. The path must name a new file and cannot end with a directory separator or a `.` component. |

Supply at least one pattern. When both are present, the same address must satisfy both. For a quick key-generation or wallet-recovery test, use `--prefix=T`. Before searching, stderr shows the estimated address trials per match. The 2^64 work limit applies to that estimate and also rejects patterns that no checksummed address can match. Progress on stderr reports candidate keys and keys/s across all workers, with an average time per match at the current rate. After the key file is saved, stdout receives only the public address followed by a newline. Ctrl+C interrupts the search.

## Protocol and wallet recovery

| Object | Bytes |
| --- | --- |
| Raw Falcon-512 public key | 897 bytes including the Falcon header `09` |
| Tidecoin public-key identity | `07` followed by the complete raw public key |
| HASH160(x) | RIPEMD-160(SHA-256(x)) |
| Redeem script | `00 14` followed by HASH160 of the Tidecoin public-key identity |
| Mainnet P2SH address | Base58Check of `41` followed by HASH160 of the redeem script |
| Output script | `a9 14` followed by HASH160 of the redeem script, then `87` |
| Mainnet legacy WIF | Base58Check of `7d` + 1,281-byte raw Falcon secret (starts with `59`) + `01` + 897-byte raw public key |

Hex bytes above are in serialized order. Base58Check appends the first four bytes of double SHA-256. The `07` participates in the key ID. The public key inside the legacy WIF starts with `09`. Changing either encoding breaks the wallet identity.

The text after the colon is the plaintext spending key. For a descriptor wallet the receiving policy is `sh(wpkh(<WIF>))`. Core's `getdescriptorinfo` can parse the private descriptor and return a checksummed public descriptor. Running `deriveaddresses` on that public descriptor should yield the address before the colon. For a spending-wallet import, use the original private descriptor with its input checksum. An unrelated wallet seed cannot recreate these independently generated keys. Back up the key file privately.

The export implements v0.18.3's WIF and modern Core's `EncodeSecretLegacy`. Newer Core also supports a shorter scheme-prefixed private-key export. The program targets the historical script's mainnet address and key format. Recovery in the v0.18.3 wallet remains unverified. Its legacy `importprivkey` path still needs a test that discovers an output paying the wrapped script and spends it after reopening the wallet. [v0.18.3 key I/O](https://github.com/tidecoin/tidecoin/blob/7b525367e9ea1b614aa380a52394f0e3d3878aa9/src/key_io.cpp) · [v0.18.3 wallet import](https://github.com/tidecoin/tidecoin/blob/7b525367e9ea1b614aa380a52394f0e3d3878aa9/src/wallet/rpcdump.cpp#L104) · [Modern key I/O](https://github.com/tidecoin/tidecoin/blob/e4d42b37913c7cfc89e507130724e90dff466328/src/key_io.cpp) · [Mainnet parameters](https://github.com/tidecoin/tidecoin/blob/e4d42b37913c7cfc89e507130724e90dff466328/src/kernel/chainparams.cpp) · [Descriptor expansion](https://github.com/tidecoin/tidecoin/blob/e4d42b37913c7cfc89e507130724e90dff466328/src/script/descriptor.cpp)

## Search and key handling

Each CPU worker draws a fresh 48-byte seed from the OS for each preview. Core's PQClean key generation samples (f, g) from SHAKE256 of the seed until a pair passes its coefficient, norm, orthogonalized-norm and invertibility checks. It then computes the public key h = g/f mod q and solves the NTRU equation. The solver dominates key generation time, and the address depends on h alone. Workers replay the sampling and stop at h. When a preview matches the pattern, the worker runs full key generation with Tidecoin's Rust backend and keeps the match only if both public keys are identical. The solver can reject the previewed pair and retry, yielding a different public key for the same seed.

**Rotation review.** In ℤ[x]/(x⁵¹² + 1), multiplying by x moves each coefficient one place and negates the one that wraps. For 0 ≤ k < 1,024, set g′ = xᵏg, F′ = x⁻ᵏF and leave f and G unchanged. Then fG − g′F′ = fG − gF = q and h′ = xᵏh modulo q. These signed permutations preserve coefficient bounds and squared lengths. For a fixed challenge c, if s₁ + s₂h = c mod q, then s₁ + (x⁻ᵏs₂)h′ = c mod q with the same norm. The inverse permutation recovers the original solution. See the [Falcon specification](https://falcon-sign.info/falcon.pdf) and [Tidecoin verification code](https://github.com/tidecoin/tide-fn-dsa/blob/6d4c86d4a275bcd813fedd83a603d601232302d5/tide-fn-dsa-vrfy/src/lib.rs#L397-L460).

This establishes the key equation and a correspondence between valid short solutions. It does not prove that a rotated winner has the distribution of a fresh key, that the finite-precision samplers and their retries produce identical signature distributions, or that overall attack costs are equal. Selection depends on the vanity pattern, rotation order and worker timing. Search is variable-time. Keep each family private and export only one member. Treat the preview seed as a spending secret. The accepted seed and rotation reproduce the winning key, and there are only 1,024 offsets. An unrelated wallet seed cannot restore it. Back up the WIF or the wallet containing the imported private descriptor.

**Batched search.** For r from 0 through 3 the worker encodes xʳh, −xʳh, xʳh once per seed. Four 14-bit coefficients occupy seven bytes, so each rotation is a byte-aligned window. The worker hashes 16 consecutive rotations and checks matches in increasing order. It counts through the first hit, discards the entire seed if full key generation disagrees with the preview, and checks cancellation between batches. A batch never spans two seeds.

On little-endian AArch64, the default `arm-sha2` feature checks for the SHA-256 extension at runtime. On supported CPUs the miner hashes two independent inputs together, eight pairs per batch. The 898-byte public identity spans 15 padded SHA-256 blocks. Only the first and last need assembling. The other 13 come directly from the packed rotation window. The two 22-byte redeem scripts each fit in one block. See the [Arm SHA-256 experiments](benchmarks/m1/sha.md).

On x86-64 the miner picks a SHA-256 path at runtime. With AVX-512BW it hashes the whole batch at once, one message per 32-bit lane. CPUs with SHA-NI use RustCrypto, and other CPUs with AVX2 hash eight messages at a time. `cargo build --release --locked --features x86-sha2` adds experimental pairing for CPUs with SHA-NI and SSSE3 but no AVX-512BW. [Xeon measurements](benchmarks/keccak4/x86-sha2.md) showed faster hashing and mixed search results. Unsupported CPUs and builds with `portable` use RustCrypto's SHA-256 API. Winner verification always uses the independent RustCrypto path.

Both HASH160 stages use 16 independent [RIPEMD-160](https://homes.esat.kuleuven.be/~bosselae/ripemd160.html) lanes. Each input is exactly one 32-byte SHA-256 result, padded to one block with a little-endian length of 256 bits. The same round schedule drives scalar Rust, AArch64 NEON and x86-64 SSE2, AVX2 and AVX-512. NEON interleaves four vectors. The default `arm-neon` feature checks CPU support before entering the intrinsic implementation. On x86-64 the miner takes the widest supported vectors. Other architectures and builds with `portable` use the scalar code. To isolate scalar RIPEMD-160 while retaining the Arm SHA backends, build with `--no-default-features --features arm-sha2`. Use `--no-default-features --features arm-neon` to disable paired SHA-256 alone.

At startup the miner checks every lane of the first and last batch against RustCrypto, including each four-byte address checksum. It constructs the comparison keys by multiplying by x one step at a time, independently of the packed windows, and aborts on disagreement. The batch functions only see public data. The winning key and address go through a separate check before export.

The preview computes h = g/f by a fixed-size negacyclic [number-theoretic transform](https://falcon-sign.info/impl/vrfy.c.html). It uses ordinary residues modulo 12289, with precomputed powers of 7 in bit-reversed order. Sixteen independent chains of partial products reduce 512 field inversions to 16. A zero product rejects the entire pair. At startup the miner checks a known divisor by multiplication and verifies that zero is rejected. It also previews a known seed in every slot and compares the public keys with pinned digests. A faulty Keccak backend therefore stops the program. Otherwise every match would fail the comparison with full key generation and the search would never end. Full key generation and export continue to use the locked Tidecoin implementation.

The preview uses native floating point and Parseval's identity for the orthogonalized norm. Rounding near the acceptance bound can change which pair passes. The full Rust backend also groups each pair of squared terms before adding them to the norm accumulator, while Core adds each square separately. This can change which pair passes near the bound even if the preview agrees with the full Rust backend. Deterministic equality with Core is verified for the published test vectors. Universal seed parity remains unverified. [Rust norm calculation](https://github.com/tidecoin/tide-fn-dsa/blob/6d4c86d4a275bcd813fedd83a603d601232302d5/tide-fn-dsa-kgen/src/pqclean_compat.rs#L166) · [Core Falcon key generation](https://github.com/tidecoin/tidecoin/blob/e4d42b37913c7cfc89e507130724e90dff466328/src/pq/falcon-512/keygen.c)

The preview reads SHAKE256 one 64-bit lane at a time. RustCrypto's `keccak` crate selects a backend at runtime. On x86-64 it prefers AVX2 with AVX-512F and AVX-512VL, then AVX2 with BMI1 and BMI2. Both group four independent states. ARMv8 SHA3 groups two. A worker previews one seed per state and queues each stream's unread lanes. If another queue lacks room for a full block, the worker advances the empty stream alone. The software backend previews two seeds with separate permutations and no queues. Slot count can change completion order while preserving the key for each seed. The `portable` feature does not change this selection. To force software Keccak, build with `RUSTFLAGS='--cfg keccak_backend="soft"'`.

The Gaussian sampler counts the table entries above each random value instead of scanning for the first entry below it. Because the table strictly decreases, the fixed-length scan gives the same result. With AVX2 it samples four coefficients side by side and reads the stream in the same order. Workers reuse their buffers.

Before Base58 conversion, a precomputed numeric prefix range filters script hashes. For a postfix the miner compares up to seven trailing digits by reducing the 25-byte address payload modulo 58ᵈ. When d is six or seven, the modulus exceeds 2³². Subtracting the version and hash contribution from the target residue leaves at most one possible four-byte checksum. If the remainder is too large, the miner can skip both checksum hashes. With a short postfix and no selective prefix, the miner hashes a batch of checksums with the same SHA-256 path as the keys. Exact text matching handles range endpoints, longer suffixes and overlapping patterns. The miner checks the winner against the original arguments again before export.

Before exporting, the miner decodes the winning secret, re-derives its public key and recomputes the address through the original single-key RustCrypto path. It also checks the NTRU equation fG − gF = q over the integers, as Core's key generation does, then signs a fixed message with the strict Tidecoin Falcon-512 profile and requires the separate `tide-fn-dsa-vrfy` verifier to accept it and reject another message.

The WIF is exactly 2,184 bytes before Base58 encoding, including the version and checksum. Its 2,983 characters are built in groups of five digits. The miner reverses that conversion and checks every byte before allowing a write. Its loop bounds depend on the fixed format dimensions. This is not a constant-time guarantee for the generator. Seeds, secret keys, the signing self-test’s SHAKE state, WIF checksum state and conversion buffers are zeroized on normal drop. Clearing them cannot guarantee erasure of compiler temporaries or copies made by the OS.

The miner writes and syncs a staging file named `.tdc-vanity-*.wif` in the destination directory, then publishes it with overwrite protection. If another process creates the destination first, both records are preserved. The miner exits with an error and reports the path of the retained staging file on stderr. On Unix, it confirms that the destination name still refers to the file it wrote, then syncs the directory after publishing a file or retaining it for recovery.

Unix file creation requests mode `0600` subject to the process umask. The miner checks the open preflight and staging files for ownership, owner read permission, and absence of group or other permissions. An umask such as `0777` that removes owner read permission causes preflight to fail. macOS also refuses new files with inherited ACL entries and fails if it cannot inspect the ACL. It refuses volumes mounted with ownership ignored, such as external drives with "Ignore ownership on this volume", where other local users could read a `0600` file. On Unix the destination directory must be owned by the invoking user or root and must not be writable by group or others unless it has the sticky bit, as `/tmp` does; otherwise another account could swap the key file. Mode bits do not show macOS ACL entries on the directory itself. Windows creates the file with a protected owner-only DACL and requires a volume with persistent ACL support; it does not inspect the directory's permissions. Use a directory under your control. On Unix the miner disables core dumps, and on Linux it also blocks same-user debuggers by marking the process non-dumpable. The WIF is unencrypted on disk, and OS swap and Windows crash dumps may contain process memory.

## Search performance

One worker searches **3.4 times as fast as v0.2.3** on an Intel Xeon
Platinum 8370C with AVX-512, and **11.6% faster** on a performance core of
an Apple M1. These are short, fixed-work measurements on two hosts.

| CPU, one worker | v0.2.3 trials/s | `d530973` trials/s | Change |
| --- | ---: | ---: | ---: |
| Xeon, AVX-512 | 399,122 | 1,376,514 | 3.4 times |
| Apple M1, performance core | 1,240,137 | 1,384,100 | +11.6% |

v0.2.5 releases this code, built with Rust 1.101.0. That compiler gave the
same gain on the M1 (+11.5%). The Xeon has not been measured with it. Eight
workers on the M1 gained [5.7%](benchmarks/keccak4/batch16.md#rust-11010-and-eight-workers)
over v0.2.3, because the efficiency cores gained nothing.

Most of the Xeon gain comes from hashing [16 keys per batch](benchmarks/keccak4/batch16.md)
in SIMD registers. That page also estimates CPUs without AVX-512, lists the
experiments that failed and [what to try next](benchmarks/keccak4/batch16.md#what-to-try-next).
Four-state Keccak contributed roughly 40% before that. The [Keccak comparison](benchmarks/keccak4/README.md)
covers six tags and both backends. Each search trial checks an address. Up
to 1,024 trials can share one preview.

The [paired CLI benchmark](benchmarks/README.md) times complete searches,
including verification and the durable file write. The [M1 results](benchmarks/m1/README.md)
separate that measurement from sustained search speed and easy-match latency.

### Initial four-way hashing study

Median address trials per second on an eight-core Apple M1, macOS 27.2.1, 17 December 2026. The first column of rates uses the [published v0.2.0 binary](https://github.com/CyberKiska/tidecoin-vanity-address-generator/releases/tag/v0.2.0). The next three use Rust 1.100.1 with the same locked dependencies and release profile. The rebuilt baseline is unmodified [v0.2.0 source](https://github.com/CyberKiska/tidecoin-vanity-address-generator/tree/ed9f03ef23befc07463acfd78a2c156f43b0b094). Scalar retains the same accelerated SHA backends as NEON.

| Pattern | Workers | Published | Rebuilt | Four-way scalar | Four-way NEON | NEON vs published |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Prefix | 1 | 780,931 | 760,679 | 998,826 | 999,115 | +27.9% |
| Prefix | 8 | 4,323,783 | 4,330,811 | 5,131,365 | 5,393,621 | +24.7% |
| Suffix | 1 | 689,674 | 693,969 | 900,758 | 908,186 | +31.7% |
| Suffix | 8 | 3,864,381 | 3,873,310 | 4,630,712 | 4,753,206 | +23.0% |

Each cell uses three fresh CLI processes in shuffled order. Run with `--prefix=TDe1234567` or `--postfix=123456789`, a private temporary output path and the indicated worker count. Record the first five-second progress report and stop the process. These short samples include OS randomness, previewing, hashing and matching. They exclude successful key export. The rates count related candidates and can include previews later rejected by full key generation. They do not measure independent keys per second or sustained performance.

Most of the gain came from batching. NEON and scalar were within 1% on one worker. With eight workers NEON led by 5.1% on prefixes and 2.6% on suffixes. The sample ranges overlap, so the small backend differences may vary with CPU scheduling and load.

In a separate single-thread test of one million 32-byte hashes per backend, medians over five runs were 4.96 million hashes/s for RustCrypto, 12.77 million for four-way scalar and 14.22 million for NEON. This isolates RIPEMD-160 and excludes SHA-256, previewing and matching. To repeat it, run `cargo test --locked --release --bin tdc-vanity ripemd4::tests::digest_benchmark -- --ignored --nocapture --test-threads=1`.

## Verification

```sh
cargo fmt --all -- --check
cargo test --locked
cargo test --release --locked --no-default-features
cargo test --release --locked --no-default-features --features arm-sha2
cargo clippy --all-targets --locked -- -D warnings
RUSTFLAGS='--cfg sha2_backend="soft" --cfg keccak_backend="soft"' cargo test --release --locked --no-default-features --features portable -- --include-ignored --show-output
cargo test --release --locked -- --include-ignored --show-output
```

The release checks with `--include-ignored` compare 65,536 script hashes with the single-key implementation and a recorded v0.2.0 digest. They sign, verify and decode 2,048 WIFs covering every offset of two fixed seeds and check a digest of their ordered addresses. The [preview benchmark](benchmarks/README.md#preview-throughput) times exactly 8,192 completions and checks the ordered digest afterward. A separate worker test verifies a first match on trial 1,048,574 for three search patterns. Fast tests run every SHA-256 and RIPEMD-160 backend that the CPU supports, whether or not the search selects it. They cover all 16 input alignments and every byte position of the public key, four OpenSSL RIPEMD-160 vectors, bit changes across all 16 lanes, rotation boundaries, the first hit in each lane, exact counts and cancellation.

The [native CI workflow](.github/workflows/native-tests.yml) pins Rust 1.101.0 and runs default and portable tests on macOS arm64, Linux x86-64 GNU and Windows x64 MSVC. Linux also runs the full release suite for static `x86_64-unknown-linux-musl`. The release workflow calls the same suite on the commit it packages.

CI checks the selected Keccak backend and width against the runner's CPU features. Linux x86-64 requires four-state acceleration. Each x86-64 job also forces each supported Keccak backend in a separate test build and logs skipped variants. It fails if a SHA-256, RIPEMD-160 or sampler backend that the runner supports was not tested. Clippy checks the default, `x86-sha2` and `portable` builds. To require a specific backend in a local test, set `TDC_TEST_KECCAK` to `avx2`, `avx512`, `aarch64_sha3` or `soft`. This checks dispatch without changing it. The portable job requests software SHA-256 and Keccak through `RUSTFLAGS` and requires single-state Keccak.

The macOS job exercises paired SHA-256 and NEON RIPEMD-160 together and independently. Supported x86-64 runners also exercise AVX2 Falcon decoding. Test output reports the RIPEMD-160, Keccak and Falcon paths exercised and each SHA-256 backend checked at all alignments.

The access tests reopen both files from a publication race. On macOS they also check that an inheritable read ACL, and a disk image attached with ownership ignored, cause rejection before mining. On Linux CI uses `setfacl` and `getfacl` to check that the default ACL's inherited read grant is masked on both files. The Unix suite also checks rejection with umask `0777`. On Windows the tests inspect the protected NTFS DACL and its sole `OWNER RIGHTS` full-access entry. The hosted jobs try a second unprivileged identity and report a pass or a skip with the reason. A pass requires that identity to read a control file in the same directory and receive access denied opening both key files.

For local runs, `TDC_TEST_DEFAULT_ACL=1` enables the Linux ACL fixture and `TDC_TEST_SECOND_IDENTITY=1` attempts the Unix second-user check via noninteractive `sudo` as `nobody`.

The export tests verify the complete legacy WIF against Core's public fixture, check a published P2SH script/address vector, and reject a forged secret that decodes but fails the NTRU equation. The seeded key-generation tests compare the raw public and secret key digests with Core's Falcon C implementation for three fixed seeds. The preview test requires agreement with full Rust key generation for those three seeds and for at least 22 of 24 fixed seeds overall. The worker regression uses a Core rc3 fixture whose first and final public keys differ after a solver retry. Both digests are checked, and the worker must discard the matching preview and return the key and address independently derived from a later seed. In a separate run on 2,000 random seeds, the preview agreed on all 2,000 with a reference built from the backend's own internal checks. [Core wallet fixture](https://github.com/tidecoin/tidecoin/blob/e4d42b37913c7cfc89e507130724e90dff466328/src/test/data/falcon512_legacy_wif.json) · [Core address vectors](https://github.com/tidecoin/tidecoin/blob/e4d42b37913c7cfc89e507130724e90dff466328/src/test/data/key_io_valid.json)

Further tests compare the counting sampler with Falcon's scan at every table boundary and on 200,000 stream values. They also compare grouped Keccak permutations with single ones, and every lane source with the Tidecoin backend's SHAKE256 through uneven reads, full queues and a reseed. The AVX2 sampler must match the scalar one, including its position in the stream. The startup check must reject a pipeline with one flipped bit in any of its four slots. The two-slot and four-slot pipelines must reproduce a digest of 256 seeds and public keys computed with v0.2.3. Rotation tests require all 1,024 rotations of a key to be distinct, to equal their byte-window encodings and to return to the start, and rotated secret keys at several offsets, including 0, 511, 512 and 1,023, to re-derive the rotated public key, satisfy the NTRU equation and pass the signing self-test; the worker must return the requested rotation even at offset 1,023. A postfix test compares the payload arithmetic with Base58 text for 2,000 hashes. They cover matching, difficulty limits, concurrent publication that keeps the losing record, private output including inherited macOS ACLs, rejection of existing files and of directories other users can write, detection of a replaced destination name, and disabled core dumps.

`scripts/release-audit.sh` checks `Cargo.lock` with cargo-deny 0.19.5 against a pinned [RustSec database revision](https://github.com/RustSec/advisory-db/tree/9cf119a0fb78a6366f6b65fe71e6a8bdee3d52e8). On 28 December 2026 it reported no advisories for the locked versions. Refresh the pin before each release.

The wallet integration check targets wallet-enabled `tidecoind` and `tidecoin-cli` at [Core v1.0.1](https://github.com/tidecoin/tidecoin/releases/tag/v1.0.1), commit `e4d42b37913c7cfc89e507130724e90dff466328`. Verify the release archive before use. The harness checks the reported versions, requires Python 3 with RIPEMD-160 in `hashlib` and binds IPv4 loopback RPC. Run both commands to cover [pre-activation and strict verification](https://github.com/tidecoin/tidecoin/blob/e4d42b37913c7cfc89e507130724e90dff466328/src/validation.cpp#L280-L291).

The workflow's manual `wallet` option runs a separate Linux job, and every release workflow run repeats the round trip with the packaged Linux executable. It verifies the release checksum manifest against the pinned builder fingerprint, checks the Linux archive against that manifest, and then runs the wallet harness in both modes. Routine pull requests run only the native matrix.

```sh
cargo build --release --locked
python3 tests/core_descriptor.py --miner ./target/release/tdc-vanity \
  --daemon /path/to/tidecoind --cli /path/to/tidecoin-cli
python3 tests/core_descriptor.py --strict --miner ./target/release/tdc-vanity \
  --daemon /path/to/tidecoind --cli /path/to/tidecoin-cli
```

The harness generates a fresh key and derives the miner's exact address on an isolated mainnet-parameter node using the unmodified WIF. Its test-only adapter changes the WIF version and checksum for regtest, then verifies the same redeem script and scriptPubKey. Regtest uses `-auxpowactivationheight=never` by default and `-auxpowactivationheight=1` with `--strict`. In each case the harness imports the private descriptor with its input checksum into a blank wallet, matures a coinbase paying the script, and restarts the node and reloads the wallet. It signs a spend of that exact output and checks mempool acceptance and block confirmation. Both nodes use temporary datadirs and have P2P and diagnostic logging disabled. The harness sends WIFs and private descriptors over stdin and reports stage results without printing RPC payloads or replies. Run it with disposable keys only and exclude its temporary files and wallet databases from artifacts.

On 17 December 2026 all eight stages passed in both modes with Core v1.0.1 on macOS arm64. The runs covered default NEON, scalar RIPEMD-160 with accelerated SHA, the portable build with software SHA-256 and a separate test build that required the winner to have offset ≥ 4. The signed manifest identified the arm64 archive by SHA-256 `b680cfd2dce57148900eb9c633e9c7cd3743cf59cea11d161c4ecf63371fd447`. The mainnet check was offline address and script derivation. Funding, signing and confirmation were confined to regtest.

The harness runs both version probes with a private temporary datadir, `-noconf` and, for the daemon, `-nosettings`, with `HOME` set to an unwritable empty directory, so it never touches the default Core data directory. An external review recorded an end-to-end pass on 22 November 2026 on macOS arm64 with the same three probe flags, before the unwritable `HOME` was added. Core was the verified upstream `v1.0.0rc3` arm64 archive (SHA-256 `af7e0eeb6c60123751a462af2ed0f5bd2f20e471f3cd728aff7739566e001e7d`), checked against `SHA256SUMS` signed by builder key fingerprint `1D1263BE881FF85C5F2947DF291A524038955927`. The miner came from a local macOS rehearsal ZIP. All eight stages passed, and the regtest spend was accepted to the mempool and confirmed in a block. On 4 December 2026 the harness passed all eight stages on macOS arm64 against the verified upstream `v1.0.0rc4` arm64 archive (SHA-256 `fcdb9b85ef0b179189bf39cf17834be481bf048c570ae8a03477eb5eb42fec85`, `SHA256SUMS` signed by the same fingerprint), once with the published v0.1.0 macOS executable and once with a local release build. rc4 changes wallet funding and fee accounting but not key, address or descriptor code. On 10 December 2026 it passed all eight stages on macOS arm64 against the verified upstream `v1.0.0` arm64 archive (SHA-256 `52a741e9b20d90e83dbd8ab95e56f077526a333e2e7ac27163468a24de5ebcc1`, `SHA256SUMS` signed by the same fingerprint), again with the published v0.1.0 executable and with a local release build. v1.0.0 changes wallet, RPC, index and cleanup code but not key, address, descriptor or chain-parameter code. With the rotation walk, it passed all eight stages for prefixes `TDe`, `TRo`, `TQm` and `TVx` against the verified rc4 archive on 6 December 2026. It passed them again against the verified v1.0.0 archive on 10 December 2026, with byte-window rotations and postfix arithmetic. Each needs about 1,300 address trials, so each export was almost certainly a rotated key rather than rotation 0 of its seed. The harness now mines `--prefix=TDe` by default for this reason. This covers Core rc3, rc4 and v1.0.0 descriptor-wallet recovery for those runs; v0.18.3 legacy-wallet recovery remains unverified.

Native debug and release tests ran on macOS arm64. The program and tests were also type-checked for Windows x86-64, Windows arm64, and Linux i686. In a separate native interoperability run, Core's C routines recovered public keys and signed and verified test messages in both strict and legacy modes using newly mined WIFs.
