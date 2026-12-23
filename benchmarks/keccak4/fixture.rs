// Append to src/main.rs in a temporary checkout only. See README.md.
// All seeds are public fixtures. Never print the WIF.

#[cfg(test)]
#[test]
fn compare_public_fixture() {
    use sha2::{Digest, Sha256, Sha384};
    use std::collections::HashMap;
    const N: usize = 1024;
    const LIMIT: usize = N + 68;
    // Allow for out-of-order completions and up to four seeds still in flight.
    let seeds: Vec<Seed> = (0..LIMIT as u64)
        .map(|i| Sha384::digest(i.to_le_bytes()).into())
        .collect();
    let mut pipeline = Preview::new();
    let mut i = 0;
    let mut produce = |record: &mut (Seed, protocol::Public)| {
        pipeline
            .next(
                &mut |dst| {
                    *dst = seeds[i];
                    i += 1;
                    Ok(())
                },
                &mut record.0,
                &mut record.1,
            )
            .unwrap();
    };
    let mut records = vec![([0; FALCON_KEYGEN_SEED_SIZE], [0; VRFY_KEY_SIZE_512]); N];
    let started = Instant::now();
    for row in &mut records {
        produce(row);
    }
    let preview_ns = started.elapsed().as_nanos();
    // Restore the first N seeds in order outside the timed interval.
    let last = records[N - 1].1;
    let mut by_seed = HashMap::new();
    for (s, pk) in records {
        assert!(by_seed.insert(s, pk).is_none());
    }
    let mut digest = Sha256::new();
    for (index, s) in seeds.iter().take(N).enumerate() {
        while !by_seed.contains_key(s) {
            let mut another = ([0; FALCON_KEYGEN_SEED_SIZE], [0; VRFY_KEY_SIZE_512]);
            produce(&mut another);
            assert!(by_seed.insert(another.0, another.1).is_none());
        }
        digest.update(s);
        digest.update(&by_seed[s]);
        if index == 255 {
            assert_eq!(
                hex::encode(digest.clone().finalize()),
                "85bc4896c28004f618299cac385f70ae55e08b64b2fd72dd2759df7c022f0860"
            );
        }
    }
    let mapping = hex::encode(digest.finalize());
    assert_eq!(
        mapping,
        "910a63b13d8c9ca5689187000c91138e2e03e4f1e30ba5f3570bd40c2cdbdf2c"
    );
    // v0.1 checks one address per preview. Later workers use the existing
    // fixed_work_search target in the 1,024th family of rotations.
    let legacy = env!("CARGO_PKG_VERSION").starts_with("0.1.");
    let address = if legacy {
        protocol::address(&protocol::script_hash(&last))
    } else {
        *b"TQVGhH8DVa8mjE9J26E7hJB2ut3waJ2Zzp"
    };
    let pattern = Pattern::new(std::str::from_utf8(&address[..10]).unwrap(), "").unwrap();
    let count = AtomicU64::new(0);
    let mut n = 0u64;
    let start = Instant::now();
    let (found, key) = worker(&pattern, &AtomicBool::new(false), &count, |s| {
        assert!(n < 1028);
        s.copy_from_slice(&Sha384::digest(n.to_le_bytes()));
        n += 1;
        Ok(())
    })
    .unwrap()
    .unwrap();
    key.verified_wif(&found).unwrap();
    let search_ns = start.elapsed().as_nanos();
    let trials = count.load(Relaxed);
    assert_eq!(address, found);
    assert_eq!(trials, if legacy { 1024 } else { 1048574 });
    let public_hash = hex::encode(Sha256::digest(key.public()));
    if legacy {
        assert_eq!(
            public_hash,
            "d787a1c9c6d90f57176a968bac9fd4778c47a96e1e2e4a9cbfd60044e1a169ba"
        );
    } else {
        assert_eq!(
            public_hash,
            "d120c022ab5b06c9d98e2907f04a64c8c5a15f8b720993ff932a8b477397f74c"
        );
    }
    println!("SAMPLE {preview_ns} {search_ns} {trials} {mapping} {public_hash}");
}
