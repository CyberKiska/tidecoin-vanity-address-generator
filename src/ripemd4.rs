//! Sixteen independent RIPEMD-160 hashes of exactly 32 bytes (SHA-256 outputs).
//! Used only for public search candidates. Export uses RustCrypto directly.
//! Round schedule adapted from RustCrypto ripemd 0.2.0, src/c160.rs (MIT,
//! Copyright (c) 2021-2026 The RustCrypto Project Developers, see THIRD-PARTY-NOTICES.txt).

/// One AVX-512 vector, two AVX2 vectors or four NEON or SSE2 vectors.
pub const LANES: usize = 16;
type Inputs = [[u8; 32]; LANES];
type Outputs = [[u8; 20]; LANES];
const IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

pub fn digest(inputs: &Inputs) -> Outputs {
    #[cfg(all(
        target_arch = "aarch64",
        feature = "arm-neon",
        not(feature = "portable")
    ))]
    if std::arch::is_aarch64_feature_detected!("neon") {
        // SAFETY: the only required target feature was just checked.
        return unsafe { neon::digest(inputs) };
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    {
        if is_x86_feature_detected!("avx512f") {
            // SAFETY: the only required target feature was just checked.
            return unsafe { avx512::digest(inputs) };
        }
        if is_x86_feature_detected!("avx2") {
            // SAFETY: the only required target feature was just checked.
            return unsafe { avx2::digest(inputs) };
        }
        // SAFETY: SSE2 is part of the x86-64 baseline.
        return unsafe { sse2::digest(inputs) };
    }
    #[allow(unreachable_code, reason = "x86-64 always has a vector backend")]
    scalar::digest(inputs)
}

// Transpose once. Each word contains the same position in L messages.
// A 256-bit message and its little-endian length fit in one padded block.
#[inline(always)]
fn block<const L: usize>(inputs: &[[u8; 32]; L]) -> [[u32; L]; 16] {
    let mut words = [[0; L]; 16];
    for (lane, input) in inputs.iter().enumerate() {
        for (word, bytes) in words.iter_mut().zip(input.as_chunks::<4>().0) {
            word[lane] = u32::from_le_bytes(*bytes);
        }
    }
    // Explicit constants avoid two memset_pattern16 calls in the macOS
    // arm64 release build when initializing the padding and bit length.
    words[8] = const { [0x80; L] };
    words[14] = const { [256; L] };
    words
}

#[inline(always)]
fn serialize<const L: usize>(state: [[u32; L]; 5]) -> [[u8; 20]; L] {
    std::array::from_fn(|lane| {
        let mut digest = [0; 20];
        for (bytes, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
            *bytes = word[lane].to_le_bytes();
        }
        digest
    })
}

/// Cover the batch with a backend that hashes L messages at a time.
#[inline(always)]
fn in_groups<const L: usize>(
    inputs: &Inputs,
    hash: impl Fn(&[[u8; 32]; L]) -> [[u8; 20]; L],
) -> Outputs {
    const { assert!(LANES.is_multiple_of(L)) };
    let mut outputs = [[0; 20]; LANES];
    for (out, group) in outputs
        .as_chunks_mut()
        .0
        .iter_mut()
        .zip(inputs.as_chunks().0)
    {
        *out = hash(group);
    }
    outputs
}

// Interleave the independent left and right lines to hide rotate latency.
// Each tuple gives the two word indices and their immediate rotation counts.
// f depends on the previous step, so it joins the sum last.
macro_rules! round {
    ($w:ident, $l:ident, $fl:ident, $kl:expr, $r:ident, $fr:ident, $kr:expr,
     $(($i:literal => $s:literal, $j:literal => $t:literal)),+) => {{
        let kl = splat($kl);
        let kr = splat($kr);
        $(
            let [a, b, c, d, e] = $l;
            let [aa, bb, cc, dd, ee] = $r;
            let left = add($fl(b, c, d), add(a, add($w[$i], kl)));
            let right = add($fr(bb, cc, dd), add(aa, add($w[$j], kr)));
            $l = [e, add(rol!(left, $s), e), b, rol!(c, 10), d];
            $r = [ee, add(rol!(right, $t), ee), bb, rol!(cc, 10), dd];
        )+
    }};
}

// Every backend expands this same schedule. select(x,y,z) takes bits from
// y where x is set and from z elsewhere. The two lines start from the same IV.
macro_rules! compress {
    ($w:ident) => {{
        let f1 = |x, y, z| xor(xor(x, y), z);
        let f2 = |x, y, z| select(x, y, z);
        let f3 = |x, y, z| xor(or_not(x, y), z);
        let f4 = |x, y, z| select(z, x, y);
        let f5 = |x, y, z| xor(x, or_not(y, z));

        let iv = super::IV.map(|x| splat(x));
        let mut l = iv;
        let mut r = iv;
        round!($w, l, f1, 0x00000000, r, f5, 0x50a28be6,
            (0 => 11, 5 => 8), (1 => 14, 14 => 9), (2 => 15, 7 => 9), (3 => 12, 0 => 11),
            (4 => 5, 9 => 13), (5 => 8, 2 => 15), (6 => 7, 11 => 15), (7 => 9, 4 => 5),
            (8 => 11, 13 => 7), (9 => 13, 6 => 7), (10 => 14, 15 => 8), (11 => 15, 8 => 11),
            (12 => 6, 1 => 14), (13 => 7, 10 => 14), (14 => 9, 3 => 12), (15 => 8, 12 => 6));
        round!($w, l, f2, 0x5a827999, r, f4, 0x5c4dd124,
            (7 => 7, 6 => 9), (4 => 6, 11 => 13), (13 => 8, 3 => 15), (1 => 13, 7 => 7),
            (10 => 11, 0 => 12), (6 => 9, 13 => 8), (15 => 7, 5 => 9), (3 => 15, 10 => 11),
            (12 => 7, 14 => 7), (0 => 12, 15 => 7), (9 => 15, 8 => 12), (5 => 9, 12 => 7),
            (2 => 11, 4 => 6), (14 => 7, 9 => 15), (11 => 13, 1 => 13), (8 => 12, 2 => 11));
        round!($w, l, f3, 0x6ed9eba1, r, f3, 0x6d703ef3,
            (3 => 11, 15 => 9), (10 => 13, 5 => 7), (14 => 6, 1 => 15), (4 => 7, 3 => 11),
            (9 => 14, 7 => 8), (15 => 9, 14 => 6), (8 => 13, 6 => 6), (1 => 15, 9 => 14),
            (2 => 14, 11 => 12), (7 => 8, 8 => 13), (0 => 13, 12 => 5), (6 => 6, 2 => 14),
            (13 => 5, 10 => 13), (11 => 12, 0 => 13), (5 => 7, 4 => 7), (12 => 5, 13 => 5));
        round!($w, l, f4, 0x8f1bbcdc, r, f2, 0x7a6d76e9,
            (1 => 11, 8 => 15), (9 => 12, 6 => 5), (11 => 14, 4 => 8), (10 => 15, 1 => 11),
            (0 => 14, 3 => 14), (8 => 15, 11 => 14), (12 => 9, 15 => 6), (4 => 8, 0 => 14),
            (13 => 9, 5 => 6), (3 => 14, 12 => 9), (7 => 5, 2 => 12), (15 => 6, 13 => 9),
            (14 => 8, 9 => 12), (5 => 6, 7 => 5), (6 => 5, 10 => 15), (2 => 12, 14 => 8));
        round!($w, l, f5, 0xa953fd4e, r, f1, 0x00000000,
            (4 => 9, 12 => 8), (0 => 15, 15 => 5), (5 => 5, 10 => 12), (9 => 11, 4 => 9),
            (7 => 6, 1 => 12), (12 => 8, 5 => 5), (2 => 13, 8 => 14), (10 => 12, 7 => 6),
            (14 => 5, 6 => 8), (1 => 12, 2 => 13), (3 => 13, 13 => 6), (8 => 14, 14 => 5),
            (11 => 11, 0 => 15), (6 => 8, 3 => 13), (15 => 5, 9 => 11), (13 => 6, 11 => 11));
        [
            add(iv[1], add(l[2], r[3])),
            add(iv[2], add(l[3], r[4])),
            add(iv[3], add(l[4], r[0])),
            add(iv[4], add(l[0], r[1])),
            add(iv[0], add(l[1], r[2])),
        ]
    }};
}

mod scalar {
    use super::{Inputs, Outputs, block, in_groups, serialize};
    use std::array::from_fn;

    type Word = [u32; 4];

    fn splat(x: u32) -> Word {
        [x; 4]
    }
    fn add(x: Word, y: Word) -> Word {
        from_fn(|i| x[i].wrapping_add(y[i]))
    }
    fn xor(x: Word, y: Word) -> Word {
        from_fn(|i| x[i] ^ y[i])
    }
    fn or_not(x: Word, y: Word) -> Word {
        from_fn(|i| x[i] | !y[i])
    }
    fn select(x: Word, y: Word, z: Word) -> Word {
        from_fn(|i| (x[i] & y[i]) | (!x[i] & z[i]))
    }
    macro_rules! rol {
        ($x:expr, $r:literal) => {
            $x.map(|word| word.rotate_left($r))
        };
    }

    pub(super) fn digest(inputs: &Inputs) -> Outputs {
        in_groups(inputs, |group| {
            let w: [Word; 16] = block(group);
            serialize(compress!(w))
        })
    }
}

/// Step all four vectors together. One vector leaves most of the core idle,
/// because each step of a line waits for the previous one.
#[cfg(all(
    target_arch = "aarch64",
    feature = "arm-neon",
    not(feature = "portable")
))]
mod neon {
    use super::{Inputs, LANES, Outputs, block, serialize};
    use std::arch::aarch64::{
        uint32x4_t, vaddq_u32, vbslq_u32, vdupq_n_u32, veorq_u32, vld1q_u32, vornq_u32,
        vshlq_n_u32, vsriq_n_u32, vst1q_u32,
    };

    type Word = [uint32x4_t; LANES / 4];

    macro_rules! each {
        ($($name:ident($($x:ident),+) = $op:ident;)+) => {$(
            #[inline]
            #[target_feature(enable = "neon")]
            fn $name($($x: Word),+) -> Word {
                [$op($($x[0]),+), $op($($x[1]),+), $op($($x[2]),+), $op($($x[3]),+)]
            }
        )+};
    }
    each! {
        add(x, y) = vaddq_u32;
        xor(x, y) = veorq_u32;
        or_not(x, y) = vornq_u32;
        select(x, y, z) = vbslq_u32;
    }
    #[inline]
    #[target_feature(enable = "neon")]
    fn splat(x: u32) -> Word {
        [vdupq_n_u32(x); LANES / 4]
    }
    macro_rules! rol {
        ($x:expr, $r:literal) => {
            $x.map(|x| vsriq_n_u32::<{ 32 - $r }>(vshlq_n_u32::<$r>(x), x))
        };
    }

    #[target_feature(enable = "neon")]
    pub(super) fn digest(inputs: &Inputs) -> Outputs {
        let w = block(inputs).map(|lanes| {
            // SAFETY: each quarter is exactly four initialized u32s.
            std::array::from_fn(|i| unsafe { vld1q_u32(lanes[4 * i..][..4].as_ptr()) })
        });
        let state: [Word; 5] = compress!(w);
        serialize(state.map(|word| {
            let mut lanes = [0; LANES];
            for (lanes, x) in lanes.as_chunks_mut::<4>().0.iter_mut().zip(word) {
                // SAFETY: the destination is writable for exactly four u32s.
                unsafe { vst1q_u32(lanes.as_mut_ptr(), x) };
            }
            lanes
        }))
    }
}

/// One module per vector width. The compiler merges the shifts and logic below
/// into the AVX-512 rotate and three-input instructions.
macro_rules! x86 {
    ($name:ident, $feature:literal, $lanes:literal, $vector:ident, $set1:ident, $add:ident,
     $and:ident, $andnot:ident, $or:ident, $xor:ident, $shl:ident, $shr:ident,
     $load:ident, $store:ident) => {
        #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
        mod $name {
            use super::{Inputs, Outputs, block, in_groups, serialize};
            use std::arch::x86_64::*;

            type Word = $vector;

            #[inline]
            #[target_feature(enable = $feature)]
            fn splat(x: u32) -> Word {
                $set1(x as i32)
            }
            #[inline]
            #[target_feature(enable = $feature)]
            fn add(x: Word, y: Word) -> Word {
                $add(x, y)
            }
            #[inline]
            #[target_feature(enable = $feature)]
            fn xor(x: Word, y: Word) -> Word {
                $xor(x, y)
            }
            #[inline]
            #[target_feature(enable = $feature)]
            fn or_not(x: Word, y: Word) -> Word {
                $or(x, $xor(y, $set1(-1)))
            }
            #[inline]
            #[target_feature(enable = $feature)]
            fn select(x: Word, y: Word, z: Word) -> Word {
                $or($and(x, y), $andnot(x, z))
            }
            macro_rules! rol {
                ($x:expr, $r:literal) => {{
                    let x = $x;
                    $or($shl::<$r>(x), $shr::<{ 32 - $r }>(x))
                }};
            }

            #[target_feature(enable = $feature)]
            pub(super) fn digest(inputs: &Inputs) -> Outputs {
                const { assert!(size_of::<Word>() == size_of::<[u32; $lanes]>()) };
                in_groups(inputs, |group: &[[u8; 32]; $lanes]| {
                    // SAFETY: each source array is exactly one initialized vector.
                    let w = block(group).map(|lanes| unsafe { $load(lanes.as_ptr().cast()) });
                    serialize(compress!(w).map(|word| {
                        let mut lanes = [0; $lanes];
                        // SAFETY: the destination is writable for exactly one vector.
                        unsafe { $store(lanes.as_mut_ptr().cast(), word) };
                        lanes
                    }))
                })
            }
        }
    };
}
x86!(
    sse2,
    "sse2",
    4,
    __m128i,
    _mm_set1_epi32,
    _mm_add_epi32,
    _mm_and_si128,
    _mm_andnot_si128,
    _mm_or_si128,
    _mm_xor_si128,
    _mm_slli_epi32,
    _mm_srli_epi32,
    _mm_loadu_si128,
    _mm_storeu_si128
);
x86!(
    avx2,
    "avx2",
    8,
    __m256i,
    _mm256_set1_epi32,
    _mm256_add_epi32,
    _mm256_and_si256,
    _mm256_andnot_si256,
    _mm256_or_si256,
    _mm256_xor_si256,
    _mm256_slli_epi32,
    _mm256_srli_epi32,
    _mm256_loadu_si256,
    _mm256_storeu_si256
);
x86!(
    avx512,
    "avx512f",
    16,
    __m512i,
    _mm512_set1_epi32,
    _mm512_add_epi32,
    _mm512_and_si512,
    _mm512_andnot_si512,
    _mm512_or_si512,
    _mm512_xor_si512,
    _mm512_slli_epi32,
    _mm512_srli_epi32,
    _mm512_loadu_si512,
    _mm512_storeu_si512
);

#[cfg(test)]
mod tests {
    use super::*;
    use ripemd::{Digest, Ripemd160};

    type Hash = fn(&Inputs) -> Outputs;

    /// Every backend this machine can run, then the one the search selects.
    fn backends() -> Vec<(&'static str, Hash)> {
        let mut all: Vec<(&'static str, Hash)> = vec![("scalar", scalar::digest)];
        // SAFETY: each backend is added only when its target feature is present.
        #[allow(unused_macros, reason = "some builds have only the scalar backend")]
        macro_rules! add {
            ($name:ident, $present:expr) => {
                if $present {
                    all.push((stringify!($name), |x| unsafe { $name::digest(x) }));
                }
            };
        }
        #[cfg(all(
            target_arch = "aarch64",
            feature = "arm-neon",
            not(feature = "portable")
        ))]
        add!(neon, std::arch::is_aarch64_feature_detected!("neon"));
        #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
        {
            add!(sse2, true);
            add!(avx2, is_x86_feature_detected!("avx2"));
            add!(avx512, is_x86_feature_detected!("avx512f"));
        }
        all.push(("dispatch", digest));
        all
    }

    #[test]
    fn known_answers() {
        // Generated independently with OpenSSL RIPEMD-160.
        let inputs = [
            [0; 32],
            std::array::from_fn(|i| i as u8),
            [255; 32],
            std::array::from_fn(|i| 31 - i as u8),
        ];
        let expected = [
            "d1a70126ff7a149ca6f9b638db084480440ff842",
            "e6babb9619d7a81272711fc546a16b211dd93957",
            "1cf4e77f5966e13e109703cd8a0df7ceda7f3dc3",
            "e8a66c476bf3d98ac1f53f102a7ad29d03678060",
        ];
        let inputs = std::array::from_fn(|lane| inputs[lane % 4]);
        for (name, hash) in backends() {
            for (lane, digest) in hash(&inputs).iter().enumerate() {
                assert_eq!(hex::encode(digest), expected[lane % 4], "{name} {lane}");
            }
            println!("PASS RIPEMD-160: {name}");
        }
    }

    #[test]
    fn lanes_are_independent() {
        let backends = backends();
        let mut inputs = [[0u8; 32]; LANES];
        for i in 0..(LANES * 256) {
            let lane = i / 256;
            inputs[lane][i % 256 / 8] ^= 1 << (i % 8);
            let expected: Outputs = inputs.map(|x| Ripemd160::digest(x).into());
            for (name, hash) in &backends {
                assert_eq!(hash(&inputs), expected, "{name}");
            }
        }
    }

    #[test]
    #[ignore = "single-thread release-mode RIPEMD-160 benchmark"]
    fn digest_benchmark() {
        use std::hint::black_box;
        use std::time::Instant;

        fn reference(inputs: &Inputs) -> Outputs {
            inputs.map(|x| Ripemd160::digest(x).into())
        }

        const BATCHES: usize = 1_000_000 / LANES;
        let inputs = std::array::from_fn(|i| [i as u8; 32]);
        let expected = reference(&inputs);
        let reference: (_, Hash) = ("RustCrypto", reference);
        for (name, hash) in std::iter::once(reference).chain(backends()) {
            assert_eq!(hash(&inputs), expected);
            let start = Instant::now();
            for _ in 0..BATCHES {
                black_box(hash(black_box(&inputs)));
            }
            let rate = (LANES * BATCHES) as f64 / start.elapsed().as_secs_f64();
            println!("{name} {rate:.0} 32-byte RIPEMD-160 hashes/s");
        }
    }
}
