#[cfg(test)]
#[test]
fn arm_script_cost() {
    use std::hint::black_box;
    use std::time::Instant;
    let h = std::array::from_fn(|i| ((i * 3191) % usize::from(Q)) as u16);
    let mut r = Rotations::new();
    r.set(&h);
    let mut v = h;
    let mut public = [0; VRFY_KEY_SIZE_512];
    for k in (0..ROTATIONS).step_by(4) {
        for hash in r.script_hashes(k) {
            encode_public(&v, &mut public);
            assert_eq!(script_hash(&public), hash);
            times_x(&mut v);
        }
    }
    let n = 196_608;
    let start = Instant::now();
    for _ in 0..n / ROTATIONS {
        for k in (0..ROTATIONS).step_by(4) {
            black_box(black_box(&r).script_hashes(k));
        }
    }
    println!("STAGE {} {}", n, start.elapsed().as_nanos());
}
