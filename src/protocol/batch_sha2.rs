//! SHA-256 over batches of equal-length, independent messages. The message
//! layout is written once. Each backend supplies the compression function:
//! two interleaved streams with SHA instructions, or one message per lane of
//! an AVX2 or AVX-512 register.
//! The round constants, padding and schedule follow FIPS 180-4 §§4–6.
//! Only public search inputs reach this module. Export uses RustCrypto.

use super::{Body, KEY_HEADER, ScriptHash};
use crate::ripemd4::{self, LANES};

#[cfg(target_arch = "aarch64")]
mod arm;
#[cfg(target_arch = "x86_64")]
mod wide;
#[cfg(all(target_arch = "x86_64", feature = "x86-sha2"))]
mod x86;

type Block = [u8; 64];

const IV: [[u32; 4]; 2] = [
    [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a],
    [0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
];

const K: [[u32; 4]; 16] = [
    [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5],
    [0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5],
    [0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3],
    [0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174],
    [0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc],
    [0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da],
    [0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7],
    [0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967],
    [0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13],
    [0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85],
    [0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3],
    [0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070],
    [0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5],
    [0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3],
    [0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208],
    [0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2],
];

/// The two batch functions of one backend. They share a macro, because
/// functions with target features cannot implement a safe trait.
macro_rules! backend {
    ($name:ident, $kernel:path, $feature:literal, $lanes:literal) => {
        mod $name {
            use super::*;
            use $kernel::{compress, initial, serialize};

            macro_rules! in_groups {
                ($hash:ident, $inputs:expr) => {{
                    let mut outputs = [Default::default(); LANES];
                    let groups = outputs.as_chunks_mut::<$lanes>().0.iter_mut();
                    for (out, &group) in groups.zip($inputs.as_chunks().0) {
                        *out = $hash(group);
                    }
                    outputs
                }};
            }

            /// The 898-byte message occupies 15 blocks. Read 13 full blocks from
            /// the packed window and assemble only the two with metadata.
            /// Keep one copy of this loop.
            #[target_feature(enable = $feature)]
            #[inline(never)]
            fn keys(bodies: [&Body; $lanes]) -> [[u8; 32]; $lanes] {
                let mut h = initial();
                let first = bodies.map(|body| {
                    let mut block = [0; 64];
                    block[..2].copy_from_slice(&KEY_HEADER);
                    block[2..].copy_from_slice(&body[..62]);
                    block
                });
                compress(&mut h, first.each_ref());
                let mid = bodies.map(|body| body[62..894].as_chunks::<64>().0);
                for i in 0..13 {
                    compress(&mut h, mid.map(|m| &m[i]));
                }
                let last = bodies.map(|body| padded(&body[894..], 898));
                compress(&mut h, last.each_ref());
                serialize(h)
            }

            #[target_feature(enable = $feature)]
            fn short(blocks: [Block; $lanes]) -> [[u8; 32]; $lanes] {
                let mut h = initial();
                compress(&mut h, blocks.each_ref());
                serialize(h)
            }

            #[target_feature(enable = $feature)]
            fn scripts(ids: [ScriptHash; $lanes]) -> [[u8; 32]; $lanes] {
                short(ids.map(|id| {
                    let mut redeem = [0; 22];
                    redeem[1] = 20;
                    redeem[2..].copy_from_slice(&id);
                    padded(&redeem, 22)
                }))
            }

            #[target_feature(enable = $feature)]
            fn double(hashes: [ScriptHash; $lanes]) -> [u32; $lanes] {
                let first = short(hashes.map(|hash| {
                    let mut payload = [0; 21];
                    payload[0] = super::super::SCRIPT_VERSION;
                    payload[1..].copy_from_slice(&hash);
                    padded(&payload, 21)
                }));
                short(first.map(|digest| padded(&digest, 32)))
                    .map(|[a, b, c, d, ..]| u32::from_be_bytes([a, b, c, d]))
            }

            #[target_feature(enable = $feature)]
            pub(super) fn script_hashes(bodies: &[&Body; LANES]) -> [ScriptHash; LANES] {
                let ids = ripemd4::digest(&in_groups!(keys, bodies));
                ripemd4::digest(&in_groups!(scripts, ids))
            }

            #[target_feature(enable = $feature)]
            pub(super) fn checksums(hashes: &[ScriptHash; LANES]) -> [u32; LANES] {
                in_groups!(double, hashes)
            }
        }
    };
}
#[cfg(target_arch = "aarch64")]
backend!(paired, super::arm, "sha2", 2);
#[cfg(all(target_arch = "x86_64", feature = "x86-sha2"))]
backend!(paired, super::x86, "sha,ssse3", 2);
#[cfg(target_arch = "x86_64")]
backend!(avx2, super::wide::avx2, "avx2", 8);
#[cfg(target_arch = "x86_64")]
backend!(avx512, super::wide::avx512, "avx512bw", 16);

/// The final block of a message with `length` bytes in all.
#[inline(always)]
fn padded(tail: &[u8], length: u64) -> Block {
    let mut block = [0; 64];
    block[..tail.len()].copy_from_slice(tail);
    block[tail.len()] = 0x80;
    block[56..].copy_from_slice(&(8 * length).to_be_bytes());
    block
}

/// Run a function of the fastest backend for this CPU, or return `None` to
/// use RustCrypto. RustCrypto already hashes single messages with the SHA
/// instructions, which matched eight AVX2 lanes on an Ice Lake Xeon.
macro_rules! dispatch {
    ($function:ident, $inputs:expr) => {{
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("sha2") {
            // SAFETY: the required target feature was just checked.
            return Some(unsafe { paired::$function($inputs) });
        }
        #[cfg(target_arch = "x86_64")]
        {
            if is_x86_feature_detected!("avx512bw") {
                // SAFETY: the required target feature was just checked.
                return Some(unsafe { avx512::$function($inputs) });
            }
            #[cfg(feature = "x86-sha2")]
            if is_x86_feature_detected!("sha") && is_x86_feature_detected!("ssse3") {
                // SAFETY: the required target features were just checked.
                return Some(unsafe { paired::$function($inputs) });
            }
            if is_x86_feature_detected!("avx2") && !is_x86_feature_detected!("sha") {
                // SAFETY: the required target feature was just checked.
                return Some(unsafe { avx2::$function($inputs) });
            }
        }
        None
    }};
}

pub(super) fn script_hashes(bodies: &[&Body; LANES]) -> Option<[ScriptHash; LANES]> {
    dispatch!(script_hashes, bodies)
}

pub(super) fn checksums(hashes: &[ScriptHash; LANES]) -> Option<[u32; LANES]> {
    dispatch!(checksums, hashes)
}

#[cfg(test)]
mod tests {
    use super::super::{Public, checksum, script_hash};
    use super::*;

    type Backend = (
        &'static str,
        fn(&[&Body; LANES]) -> [ScriptHash; LANES],
        fn(&[ScriptHash; LANES]) -> [u32; LANES],
    );

    /// Every backend this machine can run, selected or not.
    fn backends() -> Vec<Backend> {
        let mut all: Vec<Backend> = Vec::new();
        // SAFETY: each backend is added only when its target features are present.
        macro_rules! add {
            ($name:ident, $present:expr) => {
                if $present {
                    all.push((
                        stringify!($name),
                        |x| unsafe { $name::script_hashes(x) },
                        |x| unsafe { $name::checksums(x) },
                    ));
                }
            };
        }
        #[cfg(target_arch = "aarch64")]
        add!(paired, std::arch::is_aarch64_feature_detected!("sha2"));
        #[cfg(target_arch = "x86_64")]
        {
            #[cfg(feature = "x86-sha2")]
            add!(
                paired,
                is_x86_feature_detected!("sha") && is_x86_feature_detected!("ssse3")
            );
            add!(avx2, is_x86_feature_detected!("avx2"));
            add!(avx512, is_x86_feature_detected!("avx512bw"));
        }
        all
    }

    /// Flip one bit in every body byte, which covers both sides of each block
    /// boundary, with every lane at every misalignment of the 16-byte loads.
    #[test]
    fn batches_match_rustcrypto_at_every_alignment() {
        for (name, script_hashes, checksums) in backends() {
            for i in 0..896 {
                let mut storage = [[0u8; 896 + 15]; LANES];
                let bodies: [&Body; LANES] = {
                    for (lane, bytes) in storage.iter_mut().enumerate() {
                        bytes.fill(lane as u8);
                        bytes[(i + lane) % 16 + (i + 61 * lane) % 896] ^= 1 << (i % 8);
                    }
                    std::array::from_fn(|lane| {
                        storage[lane][(i + lane) % 16..].first_chunk().unwrap()
                    })
                };
                let hashes = script_hashes(&bodies);
                let expected = bodies.map(|body| {
                    let mut public: Public = [KEY_HEADER[1]; 897];
                    public[1..].copy_from_slice(body);
                    script_hash(&public)
                });
                assert_eq!(hashes, expected, "{name} {i}");
                assert_eq!(
                    checksums(&hashes),
                    hashes.each_ref().map(checksum),
                    "{name} {i}"
                );
            }
            println!("PASS SHA-256: {name} hashing at 16 alignments");
        }
    }

    #[test]
    #[ignore = "single-thread release-mode batch SHA-256 benchmark"]
    fn batch_benchmark() {
        use std::hint::black_box;
        const BATCHES: usize = 20_000;
        let storage = [[7u8; 896]; LANES];
        let bodies = storage.each_ref();
        for (name, script_hashes, checksums) in backends() {
            let hashes = script_hashes(&bodies);
            let time = |run: &dyn Fn()| {
                let start = std::time::Instant::now();
                (0..BATCHES).for_each(|_| run());
                start.elapsed().as_nanos() as f64 / (BATCHES * LANES) as f64
            };
            let script = time(&|| {
                black_box(script_hashes(black_box(&bodies)));
            });
            let check = time(&|| {
                black_box(checksums(black_box(&hashes)));
            });
            println!("{name}: {script:.1} ns per script hash, {check:.1} ns per checksum");
        }
    }
}
