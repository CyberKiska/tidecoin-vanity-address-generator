//! Two independent SHA-256 streams using the x86 SHA extensions.
//! Keep each feed-forward state in SHA256RNDS2 order across all blocks.

use super::{Block, IV, K};
use std::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_cvtsi128_si32, _mm_loadu_si128, _mm_set_epi32,
    _mm_setr_epi8, _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32,
    _mm_shuffle_epi8, _mm_shuffle_epi32, _mm_srli_si128, _mm_storeu_si128, _mm_unpackhi_epi64,
    _mm_unpacklo_epi64,
};

pub(super) type State = [__m128i; 2];

#[inline]
pub(super) fn available() -> bool {
    std::is_x86_feature_detected!("sha") && std::is_x86_feature_detected!("ssse3")
}

#[inline]
#[target_feature(enable = "sha,ssse3")]
pub(super) fn initial() -> State {
    let [[a, b, c, d], [e, f, g, h]] = IV.map(|v| v.map(|x| x as i32));
    // High to low lanes. Each two rounds exchange the halves.
    [_mm_set_epi32(a, b, e, f), _mm_set_epi32(c, d, g, h)]
}

#[inline]
#[target_feature(enable = "sha,ssse3")]
pub(super) fn first_word([abef, _]: State) -> u32 {
    _mm_cvtsi128_si32(_mm_srli_si128::<12>(abef)) as u32
}

#[inline]
#[target_feature(enable = "sha,ssse3")]
pub(super) fn serialize([abef, cdgh]: State) -> [u8; 32] {
    // In memory order the unpacked halves are BADC and FEHG. Reversing
    // each eight-byte pair also converts each word to big-endian bytes.
    let swap = _mm_setr_epi8(7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8);
    let halves = [
        _mm_unpackhi_epi64(abef, cdgh),
        _mm_unpacklo_epi64(abef, cdgh),
    ];
    let mut out = [0; 32];
    for (v, dest) in halves.into_iter().zip(out.as_chunks_mut::<16>().0) {
        // SAFETY: the unaligned store writes exactly one 16-byte chunk.
        unsafe { _mm_storeu_si128(dest.as_mut_ptr().cast(), _mm_shuffle_epi8(v, swap)) };
    }
    out
}

#[inline]
#[target_feature(enable = "sha,ssse3")]
pub(super) fn compress(states: &mut [State; 2], blocks: [&Block; 2]) {
    let before = *states;
    let be = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    let mut schedule: [[__m128i; 4]; 2] = blocks.map(|block| {
        let chunks = block.as_chunks::<16>().0;
        std::array::from_fn(|i| {
            // SAFETY: each chunk has 16 initialized bytes at any alignment.
            let v = unsafe { _mm_loadu_si128(chunks[i].as_ptr().cast()) };
            _mm_shuffle_epi8(v, be)
        })
    });
    let mut round = |group: usize| {
        // SAFETY: one group contains exactly four u32 constants.
        let k = unsafe { _mm_loadu_si128(K[group].as_ptr().cast()) };
        for (state, w) in states.iter_mut().zip(&mut schedule) {
            let [a, b, c, d] = *w;
            let [abef, cdgh] = *state;
            let wk = _mm_add_epi32(k, a);
            let cdgh = _mm_sha256rnds2_epu32(cdgh, abef, wk);
            let abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0x0e>(wk));
            *state = [abef, cdgh];
            // The four W[t-7] terms straddle the last two vectors. Stop
            // expanding after generating W[60..64].
            let next = if group < 12 {
                let partial = _mm_sha256msg1_epu32(a, b);
                let sum = _mm_add_epi32(partial, _mm_alignr_epi8::<4>(d, c));
                _mm_sha256msg2_epu32(sum, d)
            } else {
                a
            };
            *w = [b, c, d, next];
        }
    };
    for i in (0..16).step_by(4) {
        round(i);
        round(i + 1);
        round(i + 2);
        round(i + 3);
    }
    for (state, old) in states.iter_mut().zip(before) {
        state[0] = _mm_add_epi32(state[0], old[0]);
        state[1] = _mm_add_epi32(state[1], old[1]);
    }
}
