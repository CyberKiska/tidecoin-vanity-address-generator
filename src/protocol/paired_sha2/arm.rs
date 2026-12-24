//! Armv8 SHA-256 keeps ABCD and EFGH in separate registers.

use super::{Block, IV, K};
use std::arch::aarch64::{
    uint32x4_t, vaddq_u32, vld1q_u8, vld1q_u32, vreinterpretq_u8_u32, vreinterpretq_u32_u8,
    vrev32q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u8,
};

pub(super) type State = [uint32x4_t; 2];

#[inline]
pub(super) fn available() -> bool {
    std::arch::is_aarch64_feature_detected!("sha2")
}

#[inline]
#[target_feature(enable = "sha2")]
pub(super) fn initial() -> State {
    IV.each_ref().map(|v| words(v))
}

#[inline]
#[target_feature(enable = "sha2")]
pub(super) fn first_word(state: State) -> u32 {
    std::arch::aarch64::vgetq_lane_u32::<0>(state[0])
}

#[inline]
#[target_feature(enable = "sha2")]
fn words(src: &[u32; 4]) -> uint32x4_t {
    // SAFETY: exactly four initialized u32 values, with no alignment requirement.
    unsafe { vld1q_u32(src.as_ptr()) }
}

#[inline]
#[target_feature(enable = "sha2")]
pub(super) fn serialize(state: State) -> [u8; 32] {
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
pub(super) fn compress(states: &mut [State; 2], blocks: [&Block; 2]) {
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
