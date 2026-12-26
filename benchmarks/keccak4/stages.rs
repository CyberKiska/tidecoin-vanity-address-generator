// Append to src/protocol.rs in a temporary checkout. Public inputs only.
#[cfg(test)]
mod stage_costs {
    use super::*;
    use crate::pattern::Pattern;
    use std::hint::black_box;
    use std::time::Instant;

    // Encode the first two thirds once, then copy the repeated bytes.
    fn copy_third(out: &mut Rotations, h: &[u16; N]) {
        let (mut v, mut pair) = (*h, [0; 2 * N]);
        const LEN: usize = size_of::<Body>();
        for row in &mut out.0 {
            pair[..N].copy_from_slice(&v);
            for (neg, &x) in pair[N..].iter_mut().zip(&v) {
                *neg = (Q - x) % Q;
            }
            let (first, last) = row.split_at_mut(2 * LEN);
            codec::modq_encode(&pair, first).unwrap();
            last.copy_from_slice(&first[..LEN]);
            times_x(&mut v);
        }
    }

    fn streaming(body: &Body) -> [u8; 32] {
        Sha256::new()
            .chain_update(KEY_HEADER)
            .chain_update(body)
            .finalize()
            .into()
    }

    fn contiguous(body: &Body) -> [u8; 32] {
        let mut data = [0; 898];
        data[..2].copy_from_slice(&KEY_HEADER);
        data[2..].copy_from_slice(body);
        Sha256::digest(data).into()
    }

    fn redeem(id: ScriptHash) -> [u8; 32] {
        let mut data = [0; 22];
        data[1] = 20;
        data[2..].copy_from_slice(&id);
        Sha256::digest(data).into()
    }

    // Same batch API in both cases, with the generic SHA-256 implementation.
    fn generic<const COPY: bool>(r: &Rotations, k: usize) -> [ScriptHash; ripemd4::LANES] {
        let keys = std::array::from_fn(|i| {
            let body = r.body(k + i);
            if COPY {
                contiguous(body)
            } else {
                streaming(body)
            }
        });
        ripemd4::digest(&ripemd4::digest(&keys).map(redeem))
    }

    #[test]
    fn public_batches() {
        const LANES: usize = ripemd4::LANES;
        const GROUPS: usize = ROTATIONS / LANES;
        const REPEATS: usize = 64;
        let h = std::array::from_fn(|i| ((i * 3191) % usize::from(Q)) as u16);
        let mut r = Rotations::new();
        let mut scratch = Rotations::new();
        r.set(&h);
        copy_third(&mut scratch, &h);
        assert!(r.0 == scratch.0);
        let mut v = h;
        let mut public = [0; VRFY_KEY_SIZE_512];
        let mut hashes = Vec::with_capacity(GROUPS);
        let mut keys = Vec::with_capacity(GROUPS);
        for k in (0..ROTATIONS).step_by(LANES) {
            let actual = r.script_hashes(k);
            assert_eq!(actual, generic::<false>(&r, k));
            assert_eq!(actual, generic::<true>(&r, k));
            assert_eq!(checksums(&actual), actual.each_ref().map(checksum));
            for (i, hash) in actual.iter().enumerate() {
                encode_public(&v, &mut public);
                assert_eq!(script_hash(&public), *hash);
                assert_eq!(streaming(r.body(k + i)), contiguous(r.body(k + i)));
                times_x(&mut v);
            }
            hashes.push(actual);
            keys.push(std::array::from_fn(|i| streaming(r.body(k + i))));
        }
        let prefix = Pattern::new("TDe1234567", "").unwrap();
        let suffix4 = Pattern::new("", "1234").unwrap();
        let suffix7 = Pattern::new("", "1234567").unwrap();
        for pattern in [&prefix, &suffix4, &suffix7] {
            assert!(
                hashes
                    .iter()
                    .all(|group| pattern.first_match(group).is_none())
            );
        }

        // One result per input. For preparation, divide one setup by all
        // 1,024 rotations to express its cost per trial of a complete family.
        let names = [
            "pack",
            "pack_copy",
            "sha_stream",
            "sha_copy",
            "sha_script",
            "ripemd",
            "generic",
            "generic_copy",
            "dispatch",
            "checksums",
            "prefix",
            "suffix4",
            "suffix7",
        ];
        for round in 0..=6 {
            for position in 0..names.len() {
                let index = if round % 2 == 0 {
                    position
                } else {
                    names.len() - 1 - position
                };
                let name = names[index];
                macro_rules! batches {
                    ($i:ident, $expr:expr) => {{
                        let start = Instant::now();
                        for _ in 0..REPEATS {
                            for $i in 0..GROUPS {
                                black_box($expr);
                            }
                        }
                        (start.elapsed(), REPEATS * ROTATIONS)
                    }};
                }
                let (elapsed, count) = match name {
                    "pack" | "pack_copy" => {
                        let setup = if name == "pack" {
                            Rotations::set
                        } else {
                            copy_third
                        };
                        let start = Instant::now();
                        for _ in 0..1024 {
                            setup(&mut scratch, black_box(&h));
                            black_box(&scratch);
                        }
                        (start.elapsed(), 1024 * ROTATIONS)
                    }
                    "sha_stream" => batches!(
                        i,
                        std::array::from_fn::<_, LANES, _>(|j| streaming(black_box(
                            r.body(i * LANES + j)
                        )))
                    ),
                    "sha_copy" => batches!(
                        i,
                        std::array::from_fn::<_, LANES, _>(|j| contiguous(black_box(
                            r.body(i * LANES + j)
                        )))
                    ),
                    "sha_script" => batches!(i, black_box(hashes[i]).map(redeem)),
                    "ripemd" => batches!(i, ripemd4::digest(black_box(&keys[i]))),
                    "generic" => batches!(i, generic::<false>(black_box(&r), i * LANES)),
                    "generic_copy" => batches!(i, generic::<true>(black_box(&r), i * LANES)),
                    "dispatch" => batches!(i, black_box(&r).script_hashes(i * LANES)),
                    "checksums" => batches!(i, checksums(black_box(&hashes[i]))),
                    "prefix" => batches!(i, prefix.first_match(black_box(&hashes[i]))),
                    "suffix4" => batches!(i, suffix4.first_match(black_box(&hashes[i]))),
                    "suffix7" => batches!(i, suffix7.first_match(black_box(&hashes[i]))),
                    _ => unreachable!(),
                };
                if round != 0 {
                    println!(
                        "STAGE {round},{position},{name},{count},{}",
                        elapsed.as_nanos()
                    );
                }
            }
        }
    }
}
