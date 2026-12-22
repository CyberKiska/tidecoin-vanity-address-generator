//! Keccak-f[1600] on several independent states per call, through the backend
//! that RustCrypto's `keccak` crate selects for the CPU at run time.

use ::keccak::{Backend, BackendClosure, Keccak, ParState1600, State1600};

/// The x86-64 backends group four states and ARMv8 SHA3 groups two.
/// The software backend operates on one state.
pub fn width() -> usize {
    struct Width<'a>(&'a mut usize);
    impl BackendClosure for Width<'_> {
        fn call_once<B: Backend>(self) {
            *self.0 = size_of::<ParState1600<B>>() / size_of::<State1600>();
        }
    }
    let mut width = 0;
    Keccak::new().with_backend(Width(&mut width));
    width
}

/// Permutes every state, `width()` at a time.
pub fn permute(states: &mut [State1600]) {
    struct Permute<'a>(&'a mut [State1600]);
    impl BackendClosure for Permute<'_> {
        #[inline(always)]
        fn call_once<B: Backend>(self) {
            let (groups, rest) = ParState1600::<B>::slice_as_chunks_mut(self.0);
            groups.iter_mut().for_each(B::get_par_f1600());
            rest.iter_mut().for_each(B::get_f1600());
        }
    }
    Keccak::new().with_backend(Permute(states));
}

/// Both x86 backends have width four. Keep knowledge of RustCrypto's private
/// type names in test builds only, and report unfamiliar names verbatim.
#[cfg(test)]
pub(super) fn backend_name() -> &'static str {
    struct Name<'a>(&'a mut &'static str);
    impl BackendClosure for Name<'_> {
        fn call_once<B: Backend>(self) {
            *self.0 = match std::any::type_name::<B>() {
                "keccak::backends::soft::Backend" => "soft",
                "keccak::backends::aarch64_sha3::Backend" => "aarch64_sha3",
                "keccak::backends::x86::Avx2Backend" => "avx2",
                "keccak::backends::x86::Avx512Backend" => "avx512",
                other => other,
            };
        }
    }
    let mut name = "";
    Keccak::new().with_backend(Name(&mut name));
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_states_match_single_permutations() {
        let backend = backend_name();
        let width = width();
        if let Ok(expected) = std::env::var("TDC_TEST_KECCAK") {
            let expected_width = match expected.as_str() {
                "soft" => 1,
                "aarch64_sha3" => 2,
                "avx2" | "avx512" => 4,
                _ => panic!("unknown TDC_TEST_KECCAK value {expected:?}"),
            };
            assert_eq!(backend, expected, "unexpected Keccak backend");
            assert_eq!(width, expected_width, "unexpected Keccak width");
        }
        const STATES: usize = 9;
        let start: [State1600; STATES] = std::array::from_fn(|j| {
            std::array::from_fn(|i| ((25 * j + i + 1) as u64).wrapping_mul(0x9E3779B97F4A7C15))
        });
        // Every split between whole groups and leftover states.
        for count in 0..=STATES {
            let (mut together, mut alone) = (start, start);
            permute(&mut together[..count]);
            for state in &mut alone[..count] {
                permute(std::slice::from_mut(state));
            }
            assert_eq!(together, alone);
        }
        println!("PASS Keccak: {backend}, width {width}");
    }
}
