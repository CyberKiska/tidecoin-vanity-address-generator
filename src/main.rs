mod output;
mod pattern;
mod preview;
mod protocol;
mod ripemd4;

use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;
use output::Destination;
use pattern::{MAX_EXPECTED_ATTEMPTS, Pattern};
use preview::{Preview, Seed};
use protocol::{Address, KeyPair, ROTATIONS, Rotations, decode_public};
use tide_fn_dsa_kgen::{FALCON_KEYGEN_SEED_SIZE, KeyPairGenerator512, VRFY_KEY_SIZE_512};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Find one mainnet Tidecoin Falcon-512 P2SH-P2WPKH vanity address"
)]
struct Args {
    /// Literal case-sensitive start of the address, including the initial T
    #[arg(long, default_value = "")]
    prefix: String,
    /// Literal case-sensitive end of the address
    #[arg(long, default_value = "")]
    postfix: String,
    /// Search threads (default: all available logical CPUs)
    #[arg(long, value_name = "NUMBER_OF_THREADS")]
    workers: Option<NonZeroUsize>,
    /// New file for one address:WIF record. The WIF is a plaintext spending key.
    #[arg(long, value_name = "DESTINATION")]
    out: PathBuf,
}

fn worker(
    pattern: &Pattern,
    stop: &AtomicBool,
    candidates: &AtomicU64,
    mut fresh: impl FnMut(&mut Seed) -> io::Result<()>,
) -> io::Result<Option<(Address, KeyPair)>> {
    let mut preview = Preview::new();
    let mut generator = KeyPairGenerator512::default();
    let mut seed = Zeroizing::new([0; FALCON_KEYGEN_SEED_SIZE]);
    let mut public = [0; VRFY_KEY_SIZE_512];
    let mut rotations = Rotations::new();
    while !stop.load(Relaxed) {
        preview.next(&mut fresh, &mut seed, &mut public)?;
        // Each seed's key yields ROTATIONS keys (f, x^k g); see KeyPair::rotated.
        rotations.set(&decode_public(&public).expect("the preview encodes a valid h"));
        let mut k = 0;
        let hit = loop {
            if k == ROTATIONS || stop.load(Relaxed) {
                break None;
            }
            // Hash four at once, but preserve the first match and count only
            // the addresses actually tested, even on a partial final batch.
            let hashes = rotations.script_hashes(k);
            if let Some((lane, addr)) = pattern.first_match(&hashes) {
                k += lane;
                break Some(addr);
            }
            k += hashes.len();
        };
        // One shared counter update per seed keeps workers off its cache line.
        candidates.fetch_add(k as u64 + hit.is_some() as u64, Relaxed);
        let Some(addr) = hit else {
            continue;
        };
        // Only matches pay for full keygen. If it retries past the previewed
        // pair, every rotation of the preview is wrong, so drop the seed.
        let pair = KeyPair::from_seed(&mut generator, &seed)?;
        if pair.public() == &public {
            return Ok(Some((addr, pair.rotated(k)?)));
        }
    }
    Ok(None)
}

fn search(pattern: &Pattern, workers: usize) -> io::Result<(Address, KeyPair)> {
    let stop = AtomicBool::new(false);
    let candidates = AtomicU64::new(0);
    let start = Instant::now();
    let expected = pattern.expected_attempts();
    let _ = writeln!(
        io::stderr().lock(),
        "Search workers: {workers}, estimated address trials per match: {expected:.3e}"
    );
    let result = thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        let (stop, candidates) = (&stop, &candidates);
        for _ in 0..workers {
            if stop.load(Relaxed) {
                break;
            }
            let tx = tx.clone();
            let spawned = thread::Builder::new().spawn_scoped(scope, move || {
                // A failed worker must also wake the coordinator and cancel its peers.
                let result = std::panic::catch_unwind(|| {
                    worker(pattern, stop, candidates, |seed| {
                        getrandom::fill(seed).map_err(io::Error::other)
                    })
                })
                .unwrap_or_else(|_| Err(io::Error::other("search worker panicked")));
                let outcome = match result {
                    Ok(Some(hit)) => Ok(hit),
                    Ok(None) => return,
                    Err(e) => Err(e),
                };
                if !stop.swap(true, Relaxed) {
                    let _ = tx.send(outcome);
                }
            });
            if let Err(e) = spawned {
                stop.store(true, Relaxed);
                return Err(e);
            }
        }
        drop(tx);
        loop {
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(result) => return result,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other("all workers exited"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => report(candidates, start, Some(expected)),
            }
        }
    });
    report(&candidates, start, None);
    result
}

fn report(candidates: &AtomicU64, start: Instant, expected: Option<f64>) {
    let n = candidates.load(Relaxed);
    let rate = n as f64 / start.elapsed().as_secs_f64();
    let eta = expected.map_or(String::new(), |e| {
        // The search is memoryless: the average wait never shrinks.
        let secs = e / rate;
        let (div, unit) = [
            (31_557_600.0, "years"),
            (86_400.0, "days"),
            (3_600.0, "hours"),
            (60.0, "minutes"),
        ]
        .into_iter()
        .find(|&(div, _)| secs >= 2.0 * div)
        .unwrap_or((1.0, "seconds"));
        format!(", about {:.1} {unit} per match on average", secs / div)
    });
    let _ = writeln!(
        io::stderr().lock(),
        "{n} candidate keys, {rate:.1} keys/s{eta}"
    );
}

/// Keep the winning secret out of core dumps and, on Linux, away from
/// debuggers running as the same user.
#[cfg(unix)]
fn harden_process() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit only reads the initialized limit.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: PR_SET_DUMPABLE reads one unsigned long argument.
    #[cfg(target_os = "linux")]
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn run(args: Args) -> io::Result<()> {
    #[cfg(unix)]
    harden_process().map_err(|e| io::Error::other(format!("cannot disable core dumps: {e}")))?;
    let pattern = Pattern::new(&args.prefix, &args.postfix)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let expected = pattern.expected_attempts();
    if expected > MAX_EXPECTED_ATTEMPTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "pattern needs an estimated {expected:.1e} address trials per match, exceeding the 2^64 work limit"
            ),
        ));
    }
    let dest = Destination::check(&args.out)?;
    preview::check_arithmetic()?;
    protocol::check_batch_hashing()?;
    let workers = args
        .workers
        .map_or_else(thread::available_parallelism, Ok)?
        .get();
    let (address, pair) = search(&pattern, workers)?;
    // Independently confirm the original literals, even if the search
    // normalized an empty prefix or combined overlapping patterns.
    if !address.starts_with(args.prefix.as_bytes()) || !address.ends_with(args.postfix.as_bytes()) {
        return Err(io::Error::other(
            "winning address failed the requested pattern",
        ));
    }
    let wif = pair.verified_wif(&address)?;
    dest.save(&address, &wif)?;
    writeln!(
        io::stdout().lock(),
        "{}",
        std::str::from_utf8(&address).expect("Base58 is ASCII")
    )
    .map_err(|e| {
        io::Error::other(format!(
            "key file was saved, writing address to stdout failed: {e}"
        ))
    })
}

fn main() -> std::process::ExitCode {
    match run(Args::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tdc-vanity: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::{address, script_hash};
    use sha2::{Digest, Sha256, Sha384};

    #[test]
    fn worker_discards_solver_rejected_preview_and_returns_confirmed_candidate() {
        // Tidecoin Core rc3, SHA-256 of the raw public key before and after solving.
        let rejected_seed: Seed = Sha384::digest(53_u64.to_le_bytes()).into();
        let mut previewed_seed = [0; FALCON_KEYGEN_SEED_SIZE];
        let mut previewed = [0; VRFY_KEY_SIZE_512];
        Preview::new()
            .next(
                &mut |seed| {
                    *seed = rejected_seed;
                    Ok(())
                },
                &mut previewed_seed,
                &mut previewed,
            )
            .unwrap();
        assert_eq!(previewed_seed, rejected_seed);
        assert_eq!(
            hex::encode(Sha256::digest(previewed)),
            "a7c6145fec2d63a29e9ead0d4800ef975fa77b64edd04943f0d5b8814dcf50c8"
        );

        let mut generator = KeyPairGenerator512::default();
        let retried = KeyPair::from_seed(&mut generator, &rejected_seed).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(retried.public())),
            "38d18286c38baadfc7832784782d7ce67e0729400c5593710420a08cad47977d"
        );
        let pattern = Pattern::new("T", "").unwrap();
        let rejected_address = pattern
            .candidate(&script_hash(&previewed))
            .expect("the solver-rejected preview must match the pattern");

        // Give every preview slot the rejected seed before offering the winner.
        // This makes the first result independent of which slot finishes first.
        let slots = Preview::new().slots();
        let winner_seed = [0; FALCON_KEYGEN_SEED_SIZE];
        let expected = KeyPair::from_seed(&mut generator, &winner_seed).unwrap();
        let expected_address = address(&script_hash(expected.public()));
        let mut seeds = std::iter::repeat_n(rejected_seed, slots)
            .chain(std::iter::repeat_n(winner_seed, slots));
        let previews = AtomicU64::new(0);
        let (found_address, found) = worker(&pattern, &AtomicBool::new(false), &previews, |seed| {
            *seed = seeds
                .next()
                .ok_or_else(|| io::Error::other("worker exhausted the test seeds"))?;
            Ok(())
        })
        .unwrap()
        .expect("worker should return the later confirmed candidate");

        assert_ne!(
            found_address, rejected_address,
            "worker kept a rejected preview"
        );
        assert_eq!(found_address, expected_address);
        assert_eq!(found.public(), expected.public());
        // Every lane matches "T". All rejected bases must be discarded in
        // full, and only lane zero of the confirmed base should be counted.
        assert_eq!(previews.load(Relaxed), slots as u64 + 1);
    }

    #[test]
    fn worker_returns_the_matching_lane_and_counts_through_the_hit() {
        // Core vector seed 0, whose preview equals full keygen.
        let seed = [0; FALCON_KEYGEN_SEED_SIZE];
        let mut generator = KeyPairGenerator512::default();
        let base = KeyPair::from_seed(&mut generator, &seed).unwrap();
        for k in [700, 701, 702, 703, ROTATIONS - 1] {
            let target = base.rotated(k).unwrap();
            let wanted = address(&script_hash(target.public()));
            let text = std::str::from_utf8(&wanted).unwrap();
            let pattern = if k == 700 {
                Pattern::new(text, "").unwrap()
            } else {
                Pattern::new(&text[..12], &text[28..]).unwrap()
            };
            let candidates = AtomicU64::new(0);
            let mut seeds = std::iter::repeat_n(seed, Preview::new().slots());
            let (found_address, found) =
                worker(&pattern, &AtomicBool::new(false), &candidates, |s| {
                    *s = seeds.next().expect("worker skipped the matching lane");
                    Ok(())
                })
                .unwrap()
                .expect("the first seed matches");
            assert_eq!(found_address, wanted);
            assert_eq!(found.public(), target.public());
            found.verified_wif(&found_address).unwrap();
            assert_eq!(candidates.load(Relaxed), (k + 1) as u64);
        }
    }

    #[test]
    fn cancelled_worker_never_publishes_a_batch() {
        let pattern = Pattern::new("T", "").unwrap();
        let stop = AtomicBool::new(false);
        let candidates = AtomicU64::new(0);
        let hit = worker(&pattern, &stop, &candidates, |seed| {
            stop.store(true, Relaxed);
            seed.fill(0);
            Ok(())
        })
        .unwrap();
        assert!(hit.is_none());
        assert_eq!(candidates.load(Relaxed), 0);
    }

    /// Use a public fixture from v0.2.0. The same accepted key must be the
    /// first hit for all three filters, in lane 1 of the final batch. Never
    /// allow a deterministic seed source outside the unit tests.
    #[test]
    #[ignore = "release-mode fixed-work search through verified WIF encoding"]
    fn fixed_work_search() {
        const EXPECTED: &str = "TQVGhH8DVa8mjE9J26E7hJB2ut3waJ2Zzp";
        // 1,023 complete families, then k = 1,021, with two or four preview slots.
        const TRIALS: u64 = 1_048_574;
        for (name, prefix, suffix) in [
            ("prefix", &EXPECTED[..10], ""),
            ("suffix", "", &EXPECTED[25..]),
            ("mixed", &EXPECTED[..5], &EXPECTED[29..]),
        ] {
            let pattern = Pattern::new(prefix, suffix).unwrap();
            let candidates = AtomicU64::new(0);
            let mut index = 0u64;
            let start = Instant::now();
            let (address, key) = worker(&pattern, &AtomicBool::new(false), &candidates, |seed| {
                assert!(index < 1_028, "search missed the fixture");
                seed.copy_from_slice(&Sha384::digest(index.to_le_bytes()));
                index += 1;
                Ok(())
            })
            .unwrap()
            .unwrap();
            key.verified_wif(&address).unwrap();
            let elapsed = start.elapsed().as_secs_f64();
            assert_eq!(candidates.load(Relaxed), TRIALS);
            assert_eq!(address, EXPECTED.as_bytes());
            assert_eq!(
                hex::encode(Sha256::digest(key.public())),
                "d120c022ab5b06c9d98e2907f04a64c8c5a15f8b720993ff932a8b477397f74c"
            );
            println!("{name}: {TRIALS} trials through export in {elapsed:.6} s");
        }
    }

    #[cfg(unix)]
    #[test]
    fn hardening_disables_core_dumps() {
        harden_process().unwrap();
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: getrlimit writes one rlimit.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
        // SAFETY: PR_GET_DUMPABLE takes no further arguments.
        #[cfg(target_os = "linux")]
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
        println!("PASS process hardening: core dumps disabled");
    }
}
