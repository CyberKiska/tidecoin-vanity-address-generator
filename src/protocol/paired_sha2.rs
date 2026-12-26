//! Two equal-length, independent SHA-256 messages. Interleaving
//! exposes work from the second state during the first state's dependencies.
//! The round constants, padding and schedule follow FIPS 180-4 §§4–6.
//! Only public search inputs reach this module. Export uses RustCrypto.

use super::{Body, KEY_HEADER, ScriptHash};
use crate::ripemd4::{self, LANES};

#[cfg(target_arch = "aarch64")]
mod arm;
#[cfg(target_arch = "x86_64")]
mod x86;

#[cfg(target_arch = "aarch64")]
use arm as backend;
use backend::{compress, first_word, initial, serialize};
#[cfg(target_arch = "x86_64")]
use x86 as backend;

#[inline]
pub(super) fn available() -> bool {
    backend::available()
}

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

/// Apply a paired function to a whole batch. A macro, because functions with
/// target features cannot be passed as `Fn`.
macro_rules! in_pairs {
    ($hash:ident, $inputs:expr) => {{
        let mut outputs = [Default::default(); LANES];
        let pairs = outputs.as_chunks_mut().0.iter_mut();
        for (out, &pair) in pairs.zip($inputs.as_chunks().0) {
            *out = $hash(pair);
        }
        outputs
    }};
}

/// The 898-byte message occupies 15 blocks. Read 13 full blocks from the
/// packed window and assemble only the two blocks containing metadata.
/// Keep one copy of this loop.
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha2"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sha,ssse3"))]
#[inline(never)]
fn keys(bodies: [&Body; 2]) -> [[u8; 32]; 2] {
    let mut h = [initial(); 2];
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
    let last = bodies.map(|body| {
        let mut block = [0; 64];
        block[..2].copy_from_slice(&body[894..]);
        block[2] = 0x80;
        block[56..].copy_from_slice(&(898u64 * 8).to_be_bytes());
        block
    });
    compress(&mut h, last.each_ref());
    h.map(|s| serialize(s))
}

#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha2"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sha,ssse3"))]
fn scripts(ids: [ScriptHash; 2]) -> [[u8; 32]; 2] {
    let mut h = [initial(); 2];
    let blocks = ids.map(|id| {
        let mut block = [0; 64];
        block[1] = 20;
        block[2..22].copy_from_slice(&id);
        block[22] = 0x80;
        block[63] = 22 * 8;
        block
    });
    compress(&mut h, blocks.each_ref());
    h.map(|s| serialize(s))
}

#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha2"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sha,ssse3"))]
pub(super) fn script_hashes(bodies: [&Body; LANES]) -> [ScriptHash; LANES] {
    let ids = ripemd4::digest(&in_pairs!(keys, bodies));
    ripemd4::digest(&in_pairs!(scripts, ids))
}

#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha2"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sha,ssse3"))]
fn checksum_pair(hashes: [ScriptHash; 2]) -> [u32; 2] {
    let initial = [initial(); 2];
    let mut h = initial;
    let blocks = hashes.map(|hash| {
        let mut block = [0; 64];
        block[0] = super::SCRIPT_VERSION;
        block[1..21].copy_from_slice(&hash);
        block[21] = 0x80;
        block[63] = 21 * 8;
        block
    });
    compress(&mut h, blocks.each_ref());
    let blocks = h.map(|state| {
        let mut block = [0; 64];
        block[..32].copy_from_slice(&serialize(state));
        block[32] = 0x80;
        block[62] = 1; // 256 bits in big-endian order.
        block
    });
    h = initial;
    compress(&mut h, blocks.each_ref());
    // The first digest word is already the checksum as a big-endian number.
    h.map(|x| first_word(x))
}

#[cfg_attr(target_arch = "aarch64", target_feature(enable = "sha2"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sha,ssse3"))]
pub(super) fn checksums(hashes: [ScriptHash; LANES]) -> [u32; LANES] {
    in_pairs!(checksum_pair, hashes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn paired_keys_match_sha256_at_every_alignment() {
        if !available() {
            println!("SKIP paired SHA-256 requires hardware support");
            return;
        }
        // Exercise both sides of every block boundary, the last two body
        // bytes and all possible misalignments of the 128-bit loads.
        let mut storage = [0u8; 896 + 15];
        let other = [0xff; 896];
        for i in 0..896 {
            let offset = i % 16;
            storage[offset + i] ^= 1 << (i % 8);
            let key = storage[offset..].first_chunk().unwrap();
            for inputs in [[key, &other], [&other, key]] {
                let expected: [[u8; 32]; 2] = inputs.map(|body| {
                    Sha256::new()
                        .chain_update(KEY_HEADER)
                        .chain_update(body)
                        .finalize()
                        .into()
                });
                // SAFETY: the paired backend was checked above.
                assert_eq!(unsafe { keys(inputs) }, expected);
            }
        }
        println!(
            "PASS SHA-256: paired {} hashing at 16 alignments",
            std::env::consts::ARCH
        );
    }
}
