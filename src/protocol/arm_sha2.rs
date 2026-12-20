//! Two equal-length, independent SHA-256 messages on Armv8. Interleaving
//! exposes work from the second state during the first state's dependencies.
//! The round constants, padding and schedule follow FIPS 180-4 §§4–6.
//! Only public search inputs reach this module. Export uses RustCrypto.

use super::{Body, KEY_HEADER, ScriptHash};
use crate::ripemd4;
use std::arch::aarch64::{
    uint32x4_t, vaddq_u32, vld1q_u8, vld1q_u32, vreinterpretq_u8_u32, vreinterpretq_u32_u8,
    vrev32q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u8,
};

type Block = [u8; 64];
type State = [uint32x4_t; 2];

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

#[inline]
#[target_feature(enable = "sha2")]
fn words(src: &[u32; 4]) -> uint32x4_t {
    // SAFETY: exactly four initialized u32 values, with no alignment requirement.
    unsafe { vld1q_u32(src.as_ptr()) }
}

#[inline]
#[target_feature(enable = "sha2")]
fn serialize(state: State) -> [u8; 32] {
    let mut out = [0; 32];
    for (v, bytes) in state.into_iter().zip(out.as_chunks_mut::<16>().0) {
        let be = vrev32q_u8(vreinterpretq_u8_u32(v));
        // SAFETY: bytes has space for all 16 output bytes.
        unsafe { vst1q_u8(bytes.as_mut_ptr(), be) };
    }
    out
}

#[inline]
#[target_feature(enable = "sha2")]
fn compress(states: &mut [State; 2], blocks: [&Block; 2]) {
    let before = *states;
    let mut schedule: [[uint32x4_t; 4]; 2] = blocks.map(|block| {
        let chunks = block.as_chunks::<16>().0;
        std::array::from_fn(|i| {
            // SAFETY: the chunk contains exactly 16 bytes. Public-key windows
            // need not be aligned.
            let v = unsafe { vld1q_u8(chunks[i].as_ptr()) };
            vreinterpretq_u32_u8(vrev32q_u8(v))
        })
    });
    // One vector carries four successive SHA-256 words of one message.
    // Rotate the 16-word schedule, omitting expansion after word 63.
    let mut round = |group: usize| {
        let k = words(&K[group]);
        for (state, w) in states.iter_mut().zip(&mut schedule) {
            let [a, b, c, d] = *w;
            let [abcd, efgh] = *state;
            let wk = vaddq_u32(a, k);
            *state = [
                vsha256hq_u32(abcd, efgh, wk),
                vsha256h2q_u32(efgh, abcd, wk),
            ];
            let next = if group < 12 {
                vsha256su1q_u32(vsha256su0q_u32(a, b), c, d)
            } else {
                a
            };
            *w = [b, c, d, next];
        }
    };
    // Four groups return the schedule to its original register order.
    for i in (0..16).step_by(4) {
        round(i);
        round(i + 1);
        round(i + 2);
        round(i + 3);
    }
    for (state, old) in states.iter_mut().zip(before) {
        state[0] = vaddq_u32(state[0], old[0]);
        state[1] = vaddq_u32(state[1], old[1]);
    }
}

/// The 898-byte message occupies 15 blocks. Read 13 full blocks from the
/// packed window and assemble only the two blocks containing metadata.
/// Keep one copy of this loop for the two calls in each four-key batch.
#[target_feature(enable = "sha2")]
#[inline(never)]
fn keys(bodies: [&Body; 2]) -> [[u8; 32]; 2] {
    let mut h = [IV.each_ref().map(|v| words(v)); 2];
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

#[target_feature(enable = "sha2")]
fn scripts(ids: [ScriptHash; 2]) -> [[u8; 32]; 2] {
    let mut h = [IV.each_ref().map(|v| words(v)); 2];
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

#[target_feature(enable = "sha2")]
pub(super) fn script_hashes([a, b, c, d]: [&Body; 4]) -> [ScriptHash; 4] {
    let [a, b] = keys([a, b]);
    let [c, d] = keys([c, d]);
    let [a, b, c, d] = ripemd4::digest(&[a, b, c, d]);
    let [a, b] = scripts([a, b]);
    let [c, d] = scripts([c, d]);
    ripemd4::digest(&[a, b, c, d])
}

#[target_feature(enable = "sha2")]
fn checksum_pair(hashes: [ScriptHash; 2]) -> [u32; 2] {
    let initial = [IV.each_ref().map(|v| words(v)); 2];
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
    h.map(|x| std::arch::aarch64::vgetq_lane_u32::<0>(x[0]))
}

#[target_feature(enable = "sha2")]
pub(super) fn checksums([a, b, c, d]: [ScriptHash; 4]) -> [u32; 4] {
    let [a, b] = checksum_pair([a, b]);
    let [c, d] = checksum_pair([c, d]);
    [a, b, c, d]
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn paired_keys_match_sha256_at_every_alignment() {
        if !std::arch::is_aarch64_feature_detected!("sha2") {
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
            let inputs = if i % 2 == 0 {
                [key, &other]
            } else {
                [&other, key]
            };
            let expected: [[u8; 32]; 2] = inputs.map(|body| {
                Sha256::new()
                    .chain_update(KEY_HEADER)
                    .chain_update(body)
                    .finalize()
                    .into()
            });
            // SAFETY: FEAT_SHA256 was checked above.
            assert_eq!(unsafe { keys(inputs) }, expected);
        }
        println!("PASS SHA-256: paired Armv8 hashing at 16 alignments");
    }
}
