//! Orthogonalized norm of a Falcon-512 preview. Keep the same floating-point
//! operations and summation order as the v0.2.0 preview, including all 512
//! roots. Reassociating the sums can affect rejection near the threshold.

use super::{LOGN, N};
use crate::protocol::Q;
use std::sync::LazyLock;
use zeroize::Zeroize;

const _: () = assert!(N == 512);
type Complex = (f64, f64);

struct Tables {
    /// exp(i pi k / N) maps the roots of x^N + 1 onto those of x^N - 1.
    twist: [Complex; N],
    /// The stage with half-width h reads h consecutive roots at h..2h.
    roots: [Complex; N],
}

fn unit(turns: f64) -> Complex {
    let (sin, cos) = (turns * std::f64::consts::TAU).sin_cos();
    (cos, sin)
}

// Only public constants are shared. Copying the same roots to the stages
// that use them gives the inner loop a contiguous sequence of factors.
static TABLES: LazyLock<Tables> = LazyLock::new(|| {
    let twist = std::array::from_fn(|k| unit(k as f64 / (2 * N) as f64));
    let mut roots = [(0.0, 0.0); N];
    for level in 0..LOGN {
        let half = 1 << level;
        let step = N / (2 * half);
        for k in 0..half {
            roots[half + k] = twist[2 * k * step];
        }
    }
    Tables { twist, roots }
});

struct Spectra([[f64; N]; 4]);

impl Drop for Spectra {
    fn drop(&mut self) {
        self.0.as_flattened_mut().zeroize();
    }
}

/// By Parseval the squared norm of q (adj f, adj g) / (f adj f + g adj g)
/// equals q^2 / N times the sum of 1 / (|f|^2 + |g|^2) over the N roots.
/// Full key generation still decides whether a preview match can be used.
pub(super) fn orthogonal_norm_ok(f: &[i8; N], g: &[i8; N]) -> bool {
    let mut values = Spectra([[0.0; N]; 4]);
    let [f_re, f_im, g_re, g_im] = &mut values.0;
    let tables = &*TABLES;
    tables.evaluate(f, f_re, f_im);
    tables.evaluate(g, g_re, g_im);
    let sum: f64 = (0..N)
        .map(|m| {
            1.0 / (f_re[m] * f_re[m] + f_im[m] * f_im[m] + g_re[m] * g_re[m] + g_im[m] * g_im[m])
        })
        .sum();
    // Core's fpr_bnorm_max, 16822.4121.
    sum * f64::from(Q) * f64::from(Q) / (N as f64) < f64::from_bits(4670353323383631276)
}

impl Tables {
    /// Twist, then a radix-2 DFT. Fixed half-widths let the compiler
    /// vectorize independent butterflies within a stage.
    fn evaluate(&self, a: &[i8; N], re: &mut [f64; N], im: &mut [f64; N]) {
        for (k, &coef) in a.iter().enumerate() {
            let j = k.reverse_bits() >> (usize::BITS - LOGN);
            let (cos, sin) = self.twist[k];
            (re[j], im[j]) = (f64::from(coef) * cos, f64::from(coef) * sin);
        }
        self.stage::<1>(re, im);
        self.stage::<2>(re, im);
        self.stage::<4>(re, im);
        self.stage::<8>(re, im);
        self.stage::<16>(re, im);
        self.stage::<32>(re, im);
        self.stage::<64>(re, im);
        self.stage::<128>(re, im);
        self.stage::<256>(re, im);
    }

    #[inline(always)]
    fn stage<const HALF: usize>(&self, re: &mut [f64; N], im: &mut [f64; N]) {
        let blocks = re
            .chunks_exact_mut(2 * HALF)
            .zip(im.chunks_exact_mut(2 * HALF));
        for (real, imag) in blocks {
            let (top_re, bottom_re) = real.split_at_mut(HALF);
            let (top_im, bottom_im) = imag.split_at_mut(HALF);
            for k in 0..HALF {
                let (cos, sin) = self.roots[HALF + k];
                let x_re = bottom_re[k] * cos - bottom_im[k] * sin;
                let x_im = bottom_re[k] * sin + bottom_im[k] * cos;
                bottom_re[k] = top_re[k] - x_re;
                bottom_im[k] = top_im[k] - x_im;
                top_re[k] += x_re;
                top_im[k] += x_im;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Original in-place schedule and strided roots. Compare the bits,
    // including signed zeros, rather than allowing an absolute tolerance.
    fn reference(a: &[i8; N]) -> [[f64; N]; 2] {
        let mut re = [0.0; N];
        let mut im = [0.0; N];
        for (k, &coef) in a.iter().enumerate() {
            let j = k.reverse_bits() >> (usize::BITS - LOGN);
            let (cos, sin) = unit(k as f64 / (2 * N) as f64);
            (re[j], im[j]) = (f64::from(coef) * cos, f64::from(coef) * sin);
        }
        let mut half = 1;
        while half < N {
            let step = N / (2 * half);
            for start in (0..N).step_by(2 * half) {
                for k in 0..half {
                    let (cos, sin) = unit((k * step) as f64 / N as f64);
                    let (top, bottom) = (start + k, start + k + half);
                    let x_re = re[bottom] * cos - im[bottom] * sin;
                    let x_im = re[bottom] * sin + im[bottom] * cos;
                    (re[bottom], im[bottom]) = (re[top] - x_re, im[top] - x_im);
                    re[top] += x_re;
                    im[top] += x_im;
                }
            }
            half *= 2;
        }
        [re, im]
    }

    #[test]
    fn all_bins_match_the_original_bits() {
        let mut seed = 0x1e95_1234_63a5_f908u64;
        for case in 0..36 {
            let a = std::array::from_fn(|i| match case {
                0 => 0,
                1 => -31,
                2 => i8::from(i == N - 1),
                3 => {
                    if i % 2 == 0 {
                        31
                    } else {
                        -31
                    }
                }
                _ => {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    ((seed >> 32) % 63) as i8 - 31
                }
            });
            let [expected_re, expected_im] = reference(&a);
            let (mut re, mut im) = ([0.0; N], [0.0; N]);
            TABLES.evaluate(&a, &mut re, &mut im);
            for i in 0..N {
                assert_eq!(
                    re[i].to_bits(),
                    expected_re[i].to_bits(),
                    "case {case}, bin {i}"
                );
                assert_eq!(
                    im[i].to_bits(),
                    expected_im[i].to_bits(),
                    "case {case}, bin {i}"
                );
            }
        }
    }
}
