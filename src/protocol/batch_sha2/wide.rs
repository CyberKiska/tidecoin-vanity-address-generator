//! SHA-256 with one message per 32-bit lane, for eight messages in AVX2
//! registers or sixteen in AVX-512 registers.

use super::{Block, IV, K};
use std::array::from_fn;

/// Expand once per vector width. The importing module names the intrinsics.
macro_rules! kernel {
    ($feature:literal, $lanes:literal) => {
        pub(crate) type State = [Word; 8];

        macro_rules! rotr {
            ($x:expr, $r:literal) => {
                or(srli::<$r>($x), slli::<{ 32 - $r }>($x))
            };
        }

        #[inline]
        #[target_feature(enable = $feature)]
        fn xor3(x: Word, y: Word, z: Word) -> Word {
            xor(xor(x, y), z)
        }

        /// Swap words between lanes in every 4 by 4 square. Its own inverse.
        #[inline]
        #[target_feature(enable = $feature)]
        fn transpose([a, b, c, d]: [Word; 4]) -> [Word; 4] {
            let (ab, cd) = (unpacklo32(a, b), unpacklo32(c, d));
            let (ab_high, cd_high) = (unpackhi32(a, b), unpackhi32(c, d));
            [
                unpacklo64(ab, cd),
                unpackhi64(ab, cd),
                unpacklo64(ab_high, cd_high),
                unpackhi64(ab_high, cd_high),
            ]
        }

        #[inline]
        #[target_feature(enable = $feature)]
        pub(crate) fn initial() -> State {
            from_fn(|i| splat(IV.as_flattened()[i] as i32))
        }

        #[inline]
        #[target_feature(enable = $feature)]
        pub(crate) fn serialize(state: State) -> [[u8; 32]; $lanes] {
            let mut out = [[0; 32]; $lanes];
            for (half, words) in state.as_chunks::<4>().0.iter().enumerate() {
                for (row, x) in transpose(*words).into_iter().enumerate() {
                    for (i, bytes) in store(swap_bytes(x)).iter().enumerate() {
                        out[4 * i + row][16 * half..][..16].copy_from_slice(bytes);
                    }
                }
            }
            out
        }

        #[inline]
        #[target_feature(enable = $feature)]
        pub(crate) fn compress(state: &mut State, blocks: [&Block; $lanes]) {
            let mut w = [splat(0); 16];
            for (quarter, words) in w.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                *words = transpose(from_fn(|row| {
                    // Lanes row, row + 4, ... in ascending order.
                    let x = load(from_fn(|i| &blocks[4 * i + row].as_chunks().0[quarter]));
                    swap_bytes(x)
                }));
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
            for (sixteen, k) in K.as_chunks::<4>().0.iter().enumerate() {
                if sixteen != 0 {
                    for i in 0..16 {
                        let (x, y) = (w[(i + 1) % 16], w[(i + 14) % 16]);
                        let s0 = xor3(rotr!(x, 7), rotr!(x, 18), srli::<3>(x));
                        let s1 = xor3(rotr!(y, 17), rotr!(y, 19), srli::<10>(y));
                        w[i] = add(add(w[i], s0), add(w[(i + 9) % 16], s1));
                    }
                }
                macro_rules! round {
                    ($i:literal, $a:ident $b:ident $c:ident $d:ident
                     $e:ident $f:ident $g:ident $h:ident) => {
                        let s1 = xor3(rotr!($e, 6), rotr!($e, 11), rotr!($e, 25));
                        let choice = xor($g, and($e, xor($f, $g)));
                        let wk = add(w[$i], splat(k.as_flattened()[$i] as i32));
                        let t = add(add($h, wk), add(s1, choice));
                        let s0 = xor3(rotr!($a, 2), rotr!($a, 13), rotr!($a, 22));
                        let majority = or(and($a, $b), and($c, or($a, $b)));
                        $d = add($d, t);
                        $h = add(t, add(s0, majority));
                    };
                }
                round!(0, a b c d e f g h);
                round!(1, h a b c d e f g);
                round!(2, g h a b c d e f);
                round!(3, f g h a b c d e);
                round!(4, e f g h a b c d);
                round!(5, d e f g h a b c);
                round!(6, c d e f g h a b);
                round!(7, b c d e f g h a);
                round!(8, a b c d e f g h);
                round!(9, h a b c d e f g);
                round!(10, g h a b c d e f);
                round!(11, f g h a b c d e);
                round!(12, e f g h a b c d);
                round!(13, d e f g h a b c);
                round!(14, c d e f g h a b);
                round!(15, b c d e f g h a);
            }
            for (old, new) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *old = add(*old, new);
            }
        }
    };
}

pub(super) mod avx2 {
    use super::*;
    use std::arch::x86_64::{
        __m256i as Word, _mm_loadu_si128, _mm_setr_epi8, _mm256_add_epi32 as add,
        _mm256_and_si256 as and, _mm256_broadcastsi128_si256, _mm256_castsi128_si256,
        _mm256_inserti128_si256, _mm256_or_si256 as or, _mm256_set1_epi32 as splat,
        _mm256_shuffle_epi8, _mm256_slli_epi32 as slli, _mm256_srli_epi32 as srli,
        _mm256_storeu_si256, _mm256_unpackhi_epi32 as unpackhi32,
        _mm256_unpackhi_epi64 as unpackhi64, _mm256_unpacklo_epi32 as unpacklo32,
        _mm256_unpacklo_epi64 as unpacklo64, _mm256_xor_si256 as xor,
    };

    kernel!("avx2", 8);

    #[inline]
    #[target_feature(enable = "avx2")]
    fn load(quarters: [&[u8; 16]; 2]) -> Word {
        // SAFETY: each unaligned load reads exactly one 16-byte array.
        unsafe {
            let x = _mm256_castsi128_si256(_mm_loadu_si128(quarters[0].as_ptr().cast()));
            _mm256_inserti128_si256::<1>(x, _mm_loadu_si128(quarters[1].as_ptr().cast()))
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn store(x: Word) -> [[u8; 16]; 2] {
        let mut out = [[0; 16]; 2];
        // SAFETY: the unaligned store writes exactly 32 bytes.
        unsafe { _mm256_storeu_si256(out.as_mut_ptr().cast(), x) };
        out
    }

    /// Convert each word between big-endian and native byte order.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn swap_bytes(x: Word) -> Word {
        let order = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
        _mm256_shuffle_epi8(x, _mm256_broadcastsi128_si256(order))
    }
}

pub(super) mod avx512 {
    use super::*;
    use std::arch::x86_64::{
        __m512i as Word, _mm_loadu_si128, _mm_setr_epi8, _mm512_add_epi32 as add,
        _mm512_and_si512 as and, _mm512_broadcast_i32x4, _mm512_castsi128_si512,
        _mm512_inserti32x4, _mm512_or_si512 as or, _mm512_set1_epi32 as splat, _mm512_shuffle_epi8,
        _mm512_slli_epi32 as slli, _mm512_srli_epi32 as srli, _mm512_storeu_si512,
        _mm512_unpackhi_epi32 as unpackhi32, _mm512_unpackhi_epi64 as unpackhi64,
        _mm512_unpacklo_epi32 as unpacklo32, _mm512_unpacklo_epi64 as unpacklo64,
        _mm512_xor_si512 as xor,
    };

    kernel!("avx512bw", 16);

    #[inline]
    #[target_feature(enable = "avx512bw")]
    fn load(quarters: [&[u8; 16]; 4]) -> Word {
        // SAFETY: each unaligned load reads exactly one 16-byte array.
        unsafe {
            let x = _mm512_castsi128_si512(_mm_loadu_si128(quarters[0].as_ptr().cast()));
            let x = _mm512_inserti32x4::<1>(x, _mm_loadu_si128(quarters[1].as_ptr().cast()));
            let x = _mm512_inserti32x4::<2>(x, _mm_loadu_si128(quarters[2].as_ptr().cast()));
            _mm512_inserti32x4::<3>(x, _mm_loadu_si128(quarters[3].as_ptr().cast()))
        }
    }

    #[inline]
    #[target_feature(enable = "avx512bw")]
    fn store(x: Word) -> [[u8; 16]; 4] {
        let mut out = [[0; 16]; 4];
        // SAFETY: the unaligned store writes exactly 64 bytes.
        unsafe { _mm512_storeu_si512(out.as_mut_ptr().cast(), x) };
        out
    }

    /// Convert each word between big-endian and native byte order.
    #[inline]
    #[target_feature(enable = "avx512bw")]
    fn swap_bytes(x: Word) -> Word {
        let order = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
        _mm512_shuffle_epi8(x, _mm512_broadcast_i32x4(order))
    }
}
