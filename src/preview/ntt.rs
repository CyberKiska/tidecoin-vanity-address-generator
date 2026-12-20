//! Preview-only division in F_q[x]/(x^512 + 1). Use the same 512 evaluation
//! points as tide-fn-dsa, with ordinary residues in 0..q throughout. A match
//! still needs full key generation and independent export verification.

use super::N;
use crate::protocol::Q;
use zeroize::Zeroizing;

const _: () = assert!(N == 512 && Q == 12289);

// Inputs to add, sub and mul are below q. Thus sums and biased differences
// fit in u16, and products fit in u32. The modulus is a public constant.
// No table index depends on a sampled coefficient.
#[inline(always)]
fn reduce(x: u16) -> u16 {
    // 0 <= x < 2q. Underflow makes x - q larger than x.
    x.min(x.wrapping_sub(Q))
}

#[inline(always)]
fn add(x: u16, y: u16) -> u16 {
    reduce(x + y)
}

#[inline(always)]
fn sub(x: u16, y: u16) -> u16 {
    reduce(x + Q - y)
}

#[inline(always)]
const fn mul(x: u16, y: u16) -> u16 {
    ((x as u32 * y as u32) % Q as u32) as u16
}

/// Exponents only depend on the field and the transform order.
const fn power(mut x: u16, mut e: u32) -> u16 {
    let mut result = 1;
    while e != 0 {
        if e & 1 != 0 {
            result = mul(result, x);
        }
        x = mul(x, x);
        e >>= 1;
    }
    result
}

// 7 has order 2048. For Falcon-512 the first 512 ten-bit-reversed
// exponents are even. Each stage i uses slots i..2i (i a power of two).
// Inverse butterflies divide both outputs by two. Include one factor of
// 1/2 in the inverse root, and halve the sum explicitly.
const fn roots(inverse: bool) -> [u16; N] {
    let mut table = [0; N];
    let mut i = 1;
    while i < N {
        let e = (i as u32).reverse_bits() >> 22;
        table[i] = if inverse {
            mul(power(7, 2048 - e), Q.div_ceil(2))
        } else {
            power(7, e)
        };
        i += 1;
    }
    table
}

const FORWARD: [u16; N] = roots(false);
const INVERSE: [u16; N] = roots(true);

#[inline(always)]
fn stage<const HALF: usize, const BACK: bool>(a: &mut [u16; N]) {
    let groups = N / (2 * HALF);
    let table = if BACK { &INVERSE } else { &FORWARD };
    for (chunk, &w) in a.chunks_exact_mut(2 * HALF).zip(&table[groups..2 * groups]) {
        let (top, bottom) = chunk.split_at_mut(HALF);
        for i in 0..HALF {
            let (x, y) = (top[i], bottom[i]);
            if BACK {
                let sum = add(x, y);
                top[i] = (sum + (sum & 1) * Q) >> 1;
                bottom[i] = mul(sub(x, y), w);
            } else {
                let v = mul(y, w);
                top[i] = add(x, v);
                bottom[i] = sub(x, v);
            }
        }
    }
}

// Static widths let LLVM vectorize even the last, narrow butterflies.
fn forward(a: &mut [u16; N]) {
    stage::<256, false>(a);
    stage::<128, false>(a);
    stage::<64, false>(a);
    stage::<32, false>(a);
    stage::<16, false>(a);
    stage::<8, false>(a);
    stage::<4, false>(a);
    stage::<2, false>(a);
    stage::<1, false>(a);
}

fn inverse(a: &mut [u16; N]) {
    stage::<1, true>(a);
    stage::<2, true>(a);
    stage::<4, true>(a);
    stage::<8, true>(a);
    stage::<16, true>(a);
    stage::<32, true>(a);
    stage::<64, true>(a);
    stage::<128, true>(a);
    stage::<256, true>(a);
}

/// Divide independently at every root. Batch inversion trades 512 inverses
/// for 16 inverses and three modular products per coefficient. The 16
/// independent chains allow SIMD without requiring target-specific code.
fn divide(f: &[u16; N], g: &mut [u16; N]) -> bool {
    const LANES: usize = 16;
    const _: () = assert!(N.is_multiple_of(LANES));
    let f = f.as_chunks::<LANES>().0;
    let g = g.as_chunks_mut::<LANES>().0;
    let mut products = Zeroizing::new([1u16; LANES]);
    for (den, num) in f.iter().zip(g.iter_mut()) {
        for i in 0..LANES {
            // Store g_j P_{j-1} in place, where P_j = f_0 ... f_j in
            // this lane. The empty prefix is 1.
            num[i] = mul(num[i], products[i]);
            products[i] = mul(products[i], den[i]);
        }
    }
    // A product in a field is zero exactly when at least one factor is
    // zero. In that case f is not invertible. Discard the entire pair.
    if products.contains(&0) {
        return false;
    }
    for x in products.iter_mut() {
        *x = power(*x, u32::from(Q) - 2);
    }
    for (den, num) in f.iter().zip(g.iter_mut()).rev() {
        for i in 0..LANES {
            // g_j P_{j-1} / P_j = g_j / f_j. Then recover 1/P_{j-1}.
            num[i] = mul(num[i], products[i]);
            products[i] = mul(products[i], den[i]);
        }
    }
    true
}

/// Only a true result leaves a usable quotient in h.
pub(super) fn quotient(f: &[i8; N], g: &[i8; N], h: &mut [u16; N]) -> bool {
    let mut den = Zeroizing::new([0u16; N]);
    for i in 0..N {
        den[i] = reduce((i16::from(f[i]) + Q as i16) as u16);
        h[i] = reduce((i16::from(g[i]) + Q as i16) as u16);
    }
    forward(&mut den);
    forward(h);
    if !divide(&den, h) {
        return false;
    }
    inverse(h);
    true
}

/// A small public startup check. With f = 1 + x, verify f h = g directly
/// using x^N = -1. Also require rejection of a zero denominator.
pub(super) fn self_test() -> bool {
    let mut f = [0i8; N];
    let g = std::array::from_fn(|i| (i % 63) as i8 - 31);
    let mut h = [0; N];
    if quotient(&f, &g, &mut h) {
        return false;
    }
    f[0] = 1;
    f[1] = 1;
    quotient(&f, &g, &mut h)
        && (0..N).all(|i| {
            let prev = if i == 0 {
                -i32::from(h[N - 1])
            } else {
                i32::from(h[i - 1])
            };
            (i32::from(h[i]) + prev - i32::from(g[i])).rem_euclid(i32::from(Q)) == 0
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preview::{LOGN, Lanes, SeparateLanes, sample};
    use tide_fn_dsa_comm::mq;
    use tide_fn_dsa_kgen::FALCON_KEYGEN_SEED_SIZE;

    #[test]
    fn field_boundaries_and_inverses() {
        assert!(self_test());
        assert_eq!(power(7, 1024), Q - 1);
        assert_eq!(power(7, 2048), 1);
        for x in 0..2 * Q {
            assert_eq!(reduce(x), x % Q);
        }
        for x in 1..Q {
            let inv = power(x, u32::from(Q) - 2);
            assert_eq!((u32::from(x) * u32::from(inv)) % u32::from(Q), 1);
        }
    }

    #[test]
    fn transform_matches_library_including_zero_and_wraparound() {
        for input in [
            [0; N],
            [1; N],
            [Q - 1; N],
            std::array::from_fn(|i| if i == 1 { 1 } else { 0 }),
            std::array::from_fn(|i| (i * (i + 3) % usize::from(Q)) as u16),
        ] {
            let mut expected = input;
            let mut actual = input;
            mq::mqpoly_ext_to_int(LOGN, &mut expected);
            mq::mqpoly_int_to_NTT(LOGN, &mut expected);
            mq::mqpoly_int_to_ext(LOGN, &mut expected);
            forward(&mut actual);
            assert_eq!(actual, expected);
            inverse(&mut actual);
            assert_eq!(actual, input);
        }
    }

    #[test]
    fn every_noninvertible_coordinate_is_rejected() {
        let mut f = [Q - 1; N];
        for i in 0..N {
            f[i] = 0;
            assert!(!divide(&f, &mut [1; N]), "NTT bin {i}");
            f[i] = Q - 1;
        }
        let mut zero = [0; N];
        assert!(divide(&f, &mut zero));
        assert_eq!(zero, [0; N]);
    }

    fn compare(f: &[i8; N], g: &[i8; N]) -> bool {
        let mut original = [0; N];
        let mut scratch = [0; N];
        let mut h = [0; N];
        let valid = mq::mqpoly_small_is_invertible(LOGN, f, &mut scratch);
        assert_eq!(quotient(f, g, &mut h), valid);
        if valid {
            mq::mqpoly_div_small(LOGN, f, g, &mut original, &mut scratch);
            assert_eq!(h, original);
        }
        valid
    }

    #[test]
    fn quotients_match_the_original_preview() {
        assert!(!compare(&[0; N], &[1; N]));
        compare(&[31; N], &[-31; N]);
        compare(&[-128; N], &[127; N]);
        let mut lanes = SeparateLanes::new();
        lanes.reset(0, &[0x67; FALCON_KEYGEN_SEED_SIZE]);
        let (mut f, mut g) = ([0; N], [0; N]);
        let mut rejected = 0;
        for _ in 0..1024 {
            sample(&mut *lanes, 0, &mut f);
            sample(&mut *lanes, 0, &mut g);
            rejected += usize::from(!compare(&f, &g));
        }
        assert_eq!(rejected, 32);
    }
}
