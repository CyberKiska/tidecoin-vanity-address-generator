//! Keccak-f[1600] on several independent states per call, through the backend
//! that RustCrypto's `keccak` crate selects for the CPU at run time.

use ::keccak::{Backend, BackendClosure, Keccak, ParState1600, State1600};

/// How many states the CPU's backend permutes together: four with AVX2 or
/// AVX-512VL, two with ARMv8 SHA3, otherwise one.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_states_match_single_permutations() {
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
        println!("PASS Keccak: up to {} states per permutation", width());
    }
}
