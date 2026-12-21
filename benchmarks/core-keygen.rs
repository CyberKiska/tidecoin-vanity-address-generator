// Append only in a temporary test checkout. See benchmarks/README.md.
// All seeds here are public fixtures. Never print secret key bytes.
#[cfg(test)]
mod core_keygen {
    use super::*;
    use crate::preview::{Preview, Seed};
    use sha2::Sha384;

    unsafe extern "C" {
        fn pqclean_ref_keygen_seeded_512(
            seed: *const u8,
            len: usize,
            pk: *mut u8,
            sk: *mut u8,
        ) -> i32;
    }

    #[test]
    fn differential() {
        let mut generator = KeyPairGenerator512::default();
        let mut preview = Preview::new();
        let mut next = 0u64;
        let mut fresh = |seed: &mut Seed| {
            seed.copy_from_slice(&Sha384::digest(next.to_le_bytes()));
            next += 1;
            Ok(())
        };
        let mut seed = [0u8; 48];
        let mut predicted = [0u8; 897];
        let mut public = [0u8; 897];
        let mut secret = Zeroizing::new([0u8; 1281]);
        let mut retries = 0;
        let mut digest = Sha256::new();
        for i in 0..2048 {
            preview.next(&mut fresh, &mut seed, &mut predicted).unwrap();
            let pair = KeyPair::from_seed(&mut generator, &seed).unwrap();
            // SAFETY: the C wrapper reads 48 seed bytes, writes 897 and 1281
            // bytes into disjoint buffers and retains no pointers.
            let rc = unsafe {
                pqclean_ref_keygen_seeded_512(
                    seed.as_ptr(),
                    seed.len(),
                    public.as_mut_ptr(),
                    secret.as_mut_ptr(),
                )
            };
            assert_eq!(rc, 0, "Core keygen failed at {i}");
            assert!(
                pair.public == public && pair.secret.as_ref() == secret.as_slice(),
                "full keygen mismatch at {i}"
            );
            check_ntru_equation(&pair.secret).unwrap();
            digest.update(public);
            retries += usize::from(predicted != pair.public);
        }
        assert_eq!(retries, 34);
        assert_eq!(
            hex::encode(digest.finalize()),
            "edf5133aea9da57ccc669244c9ea1aa85c2ee35c3cf5cc56df73465a524d77c4"
        );
    }
}
