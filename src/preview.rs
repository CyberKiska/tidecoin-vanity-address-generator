//! Preview a Falcon-512 public key from a seed without solving the NTRU equation.
//!
//! PQClean keygen samples (f, g) from SHAKE256(seed) until a pair passes the
//! coefficient, norm, orthogonalized-norm and invertibility checks, computes
//! h = g/f mod q, and only then solves for (F, G). The address depends on h
//! alone, while the solver dominates keygen time. This module repeats the
//! sampling byte for byte and stops at h. If the solver then fails for that
//! pair, full keygen continues with a later pair. Regenerate a match with the
//! full Rust generator and compare the public keys before using it.
//!
//! Keccak dominates the remaining work. On supporting CPUs the preview groups
//! independent SHAKE256 streams while their queues have room for another block.

use std::io;

use sha2::{Digest, Sha256};
use tide_fn_dsa_comm::codec;
use tide_fn_dsa_kgen::{FALCON_KEYGEN_SEED_SIZE, FN_DSA_LOGN_512, VRFY_KEY_SIZE_512};
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::Public;

mod fft;
mod keccak;
mod ntt;

const LOGN: u32 = FN_DSA_LOGN_512;
const N: usize = 1 << LOGN;

// Falcon's CDT for sigma = 1.17 * sqrt(q / 2048), as in Core and tide-fn-dsa.
const GAUSS: [u64; 27] = [
    1283868770400643928,
    6416574995475331444,
    4078260278032692663,
    2353523259288686585,
    1227179971273316331,
    575931623374121527,
    242543240509105209,
    91437049221049666,
    30799446349977173,
    9255276791179340,
    2478152334826140,
    590642893610164,
    125206034929641,
    23590435911403,
    3948334035941,
    586753615614,
    77391054539,
    9056793210,
    940121950,
    86539696,
    7062824,
    510971,
    32764,
    1862,
    94,
    4,
    0,
];

/// The start of SHA-256 of the public key for each seed [i; 48], from full key
/// generation. Seeds 0, 1 and 2 are the Core C vectors in protocol.rs.
const KNOWN: [[u8; 8]; 4] = [
    [0x04, 0x9a, 0x39, 0x50, 0x3b, 0x55, 0x1a, 0xe8],
    [0x21, 0xd8, 0x7d, 0x44, 0x43, 0x76, 0x1e, 0x21],
    [0x54, 0xa1, 0xe2, 0xce, 0x62, 0xe6, 0x4f, 0x68],
    [0x34, 0x6c, 0xd1, 0xd8, 0x04, 0x4a, 0x8b, 0x43],
];

/// Check the division, then a known preview in every slot. The Keccak backend
/// is chosen at run time. If it were wrong, every match would fail the full key
/// comparison and the search would never end.
pub fn self_test() -> io::Result<()> {
    if !ntt::self_test() {
        return Err(io::Error::other(
            "preview polynomial division self-test failed",
        ));
    }
    if !Preview::new().reproduces_known_keys() {
        return Err(io::Error::other("preview key generation self-test failed"));
    }
    Ok(())
}

pub type Seed = [u8; FALCON_KEYGEN_SEED_SIZE];

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    NeedsSeed,
    Sampling,
    Ready,
}

/// Use the backend's parallel width, or two separate streams without queues
/// when the backend can permute only one state at a time.
/// The number of slots changes the order of the previews, never a seed's key.
#[allow(clippy::large_enum_variant, reason = "one value per worker thread")]
pub enum Preview {
    Four(Pipeline<SharedLanes<4>, 4>),
    Two(Pipeline<SharedLanes<2>, 2>),
    Separate(Pipeline<SeparateLanes, 2>),
}

impl Preview {
    pub fn new() -> Self {
        match keccak::width() {
            4 => Self::Four(Pipeline::new()),
            2 => Self::Two(Pipeline::new()),
            _ => Self::Separate(Pipeline::new()),
        }
    }

    /// Writes the next previewed seed and its public key. `fresh` supplies
    /// new seeds.
    pub fn next(
        &mut self,
        fresh: &mut impl FnMut(&mut Seed) -> io::Result<()>,
        seed: &mut Seed,
        public: &mut Public,
    ) -> io::Result<()> {
        match self {
            Self::Four(pipeline) => pipeline.next(fresh, seed, public),
            Self::Two(pipeline) => pipeline.next(fresh, seed, public),
            Self::Separate(pipeline) => pipeline.next(fresh, seed, public),
        }
    }

    fn reproduces_known_keys(&mut self) -> bool {
        match self {
            Self::Four(pipeline) => pipeline.reproduces_known_keys(),
            Self::Two(pipeline) => pipeline.reproduces_known_keys(),
            Self::Separate(pipeline) => pipeline.reproduces_known_keys(),
        }
    }

    /// Seeds in flight at once.
    #[cfg(test)]
    pub fn slots(&self) -> usize {
        match self {
            Self::Four(_) => 4,
            Self::Two(_) | Self::Separate(_) => 2,
        }
    }
}

/// A fixture budget for seeds that finish ahead of the last wanted seed.
/// The allowance applies only to the fixed test corpora.
#[cfg(test)]
const DRAIN_ALLOWANCE: usize = 64;

#[cfg(test)]
fn fixture_seeds(count: usize, slots: usize) -> Vec<Seed> {
    use sha2::Sha384;
    // Allow for both extra completions and seeds still in flight.
    (0..count + DRAIN_ALLOWANCE + slots)
        .map(|i| Sha384::digest((i as u64).to_le_bytes()).into())
        .collect()
}

/// Collect only the requested records. Removing every completed seed from
/// the index catches duplicates even among the extra records.
#[cfg(test)]
fn in_seed_order(
    seeds: &[Seed],
    count: usize,
    completed: impl Iterator<Item = (Seed, Public)>,
) -> Vec<(Seed, Public)> {
    if count == 0 {
        return Vec::new();
    }
    let mut pending: std::collections::HashMap<_, _> = seeds
        .iter()
        .copied()
        .enumerate()
        .map(|(i, s)| (s, i))
        .collect();
    let mut records: Vec<_> = seeds[..count]
        .iter()
        .map(|&seed| (seed, [0; VRFY_KEY_SIZE_512]))
        .collect();
    let mut remaining = count;
    for (seed, public) in completed.take(count + DRAIN_ALLOWANCE) {
        let index = pending
            .remove(&seed)
            .expect("duplicate or unknown preview seed");
        if index < count {
            records[index].1 = public;
            remaining -= 1;
            if remaining == 0 {
                return records;
            }
        }
    }
    let missing: Vec<_> = (0..count)
        .filter(|&i| pending.contains_key(&seeds[i]))
        .collect();
    panic!("missing preview indexes {missing:?}");
}

/// Yield the next completed record from a precomputed fixture.
#[cfg(test)]
fn fixture_completions(
    preview: &mut Preview,
    seeds: &[Seed],
) -> impl Iterator<Item = (Seed, Public)> {
    let mut inputs = seeds.iter().copied();
    let mut fresh = move |seed: &mut Seed| {
        *seed = inputs
            .next()
            .expect("preview exhausted the fixture seed budget");
        Ok(())
    };
    std::iter::repeat_with(move || {
        let (mut seed, mut public) = ([0; FALCON_KEYGEN_SEED_SIZE], [0; VRFY_KEY_SIZE_512]);
        preview.next(&mut fresh, &mut seed, &mut public).unwrap();
        (seed, public)
    })
}

/// The previews of seeds 0 to `count - 1` in seed order, where seed i is
/// SHA-384 of i as a little-endian u64. Pipelines with different slot counts
/// finish the same seeds in different orders.
#[cfg(test)]
pub fn numbered(preview: &mut Preview, count: usize) -> Vec<(Seed, Public)> {
    let seeds = fixture_seeds(count, preview.slots());
    in_seed_order(&seeds, count, fixture_completions(preview, &seeds))
}

pub struct Pipeline<L: Lanes, const W: usize> {
    lanes: Box<L>,
    phase: [Phase; W],
    seeds: [Seed; W],
    f: [[i8; N]; W],
    g: [[i8; N]; W],
    public: [Public; W],
}

impl<L: Lanes, const W: usize> Pipeline<L, W> {
    fn new() -> Self {
        Self {
            lanes: L::new(),
            phase: [Phase::NeedsSeed; W],
            seeds: [[0; FALCON_KEYGEN_SEED_SIZE]; W],
            f: [[0; N]; W],
            g: [[0; N]; W],
            public: [[0; VRFY_KEY_SIZE_512]; W],
        }
    }

    fn next(
        &mut self,
        fresh: &mut impl FnMut(&mut Seed) -> io::Result<()>,
        seed: &mut Seed,
        public: &mut Public,
    ) -> io::Result<()> {
        loop {
            if let Some(slot) = self.phase.iter().position(|&p| p == Phase::Ready) {
                *seed = self.seeds[slot];
                *public = self.public[slot];
                self.phase[slot] = Phase::NeedsSeed;
                return Ok(());
            }
            for slot in 0..W {
                if self.phase[slot] == Phase::NeedsSeed {
                    fresh(&mut self.seeds[slot])?;
                    self.lanes.reset(slot, &self.seeds[slot]);
                    self.phase[slot] = Phase::Sampling;
                }
            }
            // One (f, g) pair per slot. Sampling every f before any g keeps
            // each shared queue within about one polynomial of the others.
            for slot in 0..W {
                sample(&mut *self.lanes, slot, &mut self.f[slot]);
            }
            for slot in 0..W {
                sample(&mut *self.lanes, slot, &mut self.g[slot]);
            }
            for slot in 0..W {
                if self.passes(slot) {
                    self.phase[slot] = Phase::Ready;
                }
            }
        }
    }

    /// Give each slot its own known seed until every slot has finished one.
    fn reproduces_known_keys(&mut self) -> bool {
        const { assert!(W <= KNOWN.len()) };
        let (mut seed, mut public) = ([0; FALCON_KEYGEN_SEED_SIZE], [0; VRFY_KEY_SIZE_512]);
        let mut seen = [false; W];
        let mut started = 0;
        // An honest slot passes about one pair in ten. Bound the wait anyway.
        for _ in 0..64 * W {
            let mut fresh = |seed: &mut Seed| {
                seed.fill((started % W) as u8);
                started += 1;
                Ok(())
            };
            if self.next(&mut fresh, &mut seed, &mut public).is_err() {
                return false;
            }
            let i = usize::from(seed[0]);
            if Sha256::digest(public)[..8] != KNOWN[i] {
                return false;
            }
            seen[i] = true;
            if seen == [true; W] {
                return true;
            }
        }
        false
    }

    /// Core's checks on the slot's pair. On success, stores h as its public key.
    fn passes(&mut self, slot: usize) -> bool {
        let (f, g) = (&self.f[slot], &self.g[slot]);
        // Rejected pairs are discarded, so these tests need not be constant time.
        let in_range = f.iter().chain(g).all(|&x| (-31..=31).contains(&x));
        let norm: i32 = f.iter().chain(g).map(|&x| x as i32 * x as i32).sum();
        if !in_range || norm >= 16823 || !fft::orthogonal_norm_ok(f, g) {
            return false;
        }
        let mut h = Zeroizing::new([0u16; N]);
        if !ntt::quotient(f, g, &mut h) {
            return false;
        }
        let public = &mut self.public[slot];
        public[0] = LOGN as u8;
        codec::modq_encode(&h[..], &mut public[1..]).expect("h has N coefficients below q");
        true
    }
}

impl<L: Lanes, const W: usize> Drop for Pipeline<L, W> {
    fn drop(&mut self) {
        self.seeds.zeroize();
        self.f.zeroize();
        self.g.zeroize();
    }
}

const RATE_LANES: usize = 136 / 8;
/// Lanes a slot can hold unread: room for two polynomials (2 * 2048 values).
// Four slots stream through 128 KiB of queues, more than an x86 L1
// cache. Sample in smaller chunks if a native profile shows the misses.
const QUEUE: usize = 4096;

/// SHAKE256 streams squeezed one Keccak lane at a time. Falcon's
/// get_rng_u64 reads eight little-endian bytes at a time from offset 0, and the
/// 136-byte rate is 17 whole lanes, so every value it reads is one state lane.
pub trait Lanes {
    fn new() -> Box<Self>;
    /// Starts the slot's stream over from a 48-byte seed.
    fn reset(&mut self, slot: usize, seed: &Seed);
    fn next(&mut self, slot: usize) -> u64;
}

/// SHAKE256 state after absorbing a 48-byte seed: the suffix 1111 and the
/// first pad bit follow the seed, the last pad bit ends the 136-byte rate.
fn absorb(seed: &Seed) -> [u64; 25] {
    let mut state = [0; 25];
    for (lane, bytes) in state.iter_mut().zip(seed.as_chunks::<8>().0) {
        *lane = u64::from_le_bytes(*bytes);
    }
    state[FALCON_KEYGEN_SEED_SIZE / 8] ^= 0x1F;
    state[RATE_LANES - 1] ^= 0x80 << 56;
    state
}

/// Each stream keeps its own state and is read in place.
pub struct SeparateLanes {
    state: [[u64; 25]; 2],
    lane: [usize; 2],
}

impl Lanes for SeparateLanes {
    fn new() -> Box<Self> {
        Box::new(Self {
            state: [[0; 25]; 2],
            lane: [RATE_LANES; 2],
        })
    }

    fn reset(&mut self, slot: usize, seed: &Seed) {
        self.state[slot] = absorb(seed);
        self.lane[slot] = RATE_LANES;
    }

    #[inline(always)]
    fn next(&mut self, slot: usize) -> u64 {
        if self.lane[slot] == RATE_LANES {
            keccak::permute(std::slice::from_mut(&mut self.state[slot]));
            self.lane[slot] = 0;
        }
        self.lane[slot] += 1;
        self.state[slot][self.lane[slot] - 1]
    }
}

impl Drop for SeparateLanes {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

/// Queue one block per stream after a shared permutation. When another queue
/// lacks room, advance only the stream that ran out.
pub struct SharedLanes<const W: usize> {
    state: [[u64; 25]; W],
    queue: [[u64; QUEUE]; W],
    /// Read and write counts; `tail - head` lanes are waiting.
    head: [usize; W],
    tail: [usize; W],
}

impl<const W: usize> Lanes for SharedLanes<W> {
    fn new() -> Box<Self> {
        Box::new(Self {
            state: [[0; 25]; W],
            queue: [[0; QUEUE]; W],
            head: [0; W],
            tail: [0; W],
        })
    }

    /// Also drops the slot's unread lanes, which belong to its previous seed.
    fn reset(&mut self, slot: usize, seed: &Seed) {
        self.state[slot] = absorb(seed);
        self.head[slot] = self.tail[slot];
    }

    // Called for every lane: keep it inline, and the permutation out of line.
    #[inline(always)]
    fn next(&mut self, slot: usize) -> u64 {
        if self.head[slot] == self.tail[slot] {
            self.refill(slot);
        }
        let value = self.queue[slot][self.head[slot] % QUEUE];
        self.head[slot] += 1;
        value
    }
}

impl<const W: usize> SharedLanes<W> {
    #[inline(never)]
    fn refill(&mut self, slot: usize) {
        if (0..W).all(|s| self.tail[s] - self.head[s] + RATE_LANES <= QUEUE) {
            keccak::permute(&mut self.state);
            (0..W).for_each(|s| self.push(s));
        } else {
            // Another slot has two polynomials waiting: advance this one alone.
            keccak::permute(std::slice::from_mut(&mut self.state[slot]));
            self.push(slot);
        }
    }

    fn push(&mut self, slot: usize) {
        let queue = &mut self.queue[slot];
        let start = self.tail[slot] % QUEUE;
        let block = &self.state[slot][..RATE_LANES];
        if start <= QUEUE - RATE_LANES {
            queue[start..start + RATE_LANES].copy_from_slice(block);
        } else {
            let (first, rest) = block.split_at(QUEUE - start);
            queue[start..].copy_from_slice(first);
            queue[..rest.len()].copy_from_slice(rest);
        }
        self.tail[slot] += RATE_LANES;
    }
}

impl<const W: usize> Drop for SharedLanes<W> {
    fn drop(&mut self) {
        self.state.zeroize();
        self.queue.zeroize();
    }
}

/// Falcon's mkgauss for N = 512: the sum of two CDT samples.
fn mkgauss(lanes: &mut impl Lanes, slot: usize) -> i32 {
    let mut val = 0;
    for _ in 0..1 << (10 - LOGN) {
        let r0 = lanes.next(slot);
        val += cdt(r0, lanes.next(slot));
    }
    val
}

/// One signed CDT sample. Falcon scans the table for the first entry at or
/// below r1 and stops updating there. GAUSS[1..] strictly decreases, so that
/// index is one plus the number of entries above r1: a branch-free count the
/// compiler can vectorize. r0 supplies the sign and the zero test.
fn cdt(r0: u64, r1: u64) -> i32 {
    let r1 = r1 & LOW63;
    // For 63-bit values, the top bit of r1 - g is set exactly when r1 < g.
    let above: u64 = GAUSS[1..].iter().map(|&g| r1.wrapping_sub(g) >> 63).sum();
    signed(r0, 1 + above)
}

const LOW63: u64 = !(1 << 63);

#[inline(always)]
fn signed(r0: u64, index: u64) -> i32 {
    let neg = (r0 >> 63) as i32;
    let nonzero = ((r0 & LOW63).wrapping_sub(GAUSS[0]) >> 63) ^ 1;
    let v = (index & nonzero.wrapping_neg()) as i32;
    (v ^ -neg) + neg
}

fn sample(lanes: &mut impl Lanes, slot: usize, f: &mut [i8; N]) {
    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    if is_x86_feature_detected!("avx2") {
        // SAFETY: the only required target feature was just checked.
        return unsafe { sample_avx2(lanes, slot, f) };
    }
    sample_from(0, lanes, slot, f);
}

/// Four coefficients at a time, so that every table entry is compared with
/// eight draws in two vectors. Reads the stream in the same order as
/// sample_from, which finishes the polynomial.
#[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
#[target_feature(enable = "avx2")]
fn sample_avx2(lanes: &mut impl Lanes, slot: usize, f: &mut [i8; N]) {
    const HEAD: usize = N - 4;
    let mut draws = Zeroizing::new([[0; 8]; 2]);
    let [r0, r1] = &mut *draws;
    for block in f[..HEAD].as_chunks_mut::<4>().0 {
        for i in 0..8 {
            r0[i] = lanes.next(slot);
            r1[i] = lanes.next(slot) & LOW63;
        }
        let mut index = [1; 8];
        for &g in &GAUSS[1..] {
            for i in 0..8 {
                index[i] += r1[i].wrapping_sub(g) >> 63;
            }
        }
        for (i, out) in block.iter_mut().enumerate() {
            // Two table indices add up to at most 52.
            *out =
                (signed(r0[2 * i], index[2 * i]) + signed(r0[2 * i + 1], index[2 * i + 1])) as i8;
        }
    }
    sample_from(HEAD, lanes, slot, f);
}

/// Falcon's poly_small_mkgauss from coefficient `start`: resample the last
/// coefficient until the sum is odd, which keeps the resultant with x^N + 1 odd.
#[inline(always)]
fn sample_from(start: usize, lanes: &mut impl Lanes, slot: usize, f: &mut [i8; N]) {
    let mut parity = f[..start].iter().fold(0, |sum, &x| sum ^ i32::from(x)) & 1;
    let mut u = start;
    while u < N {
        let s = mkgauss(lanes, slot);
        if !(-127..=127).contains(&s) {
            continue;
        }
        if u == N - 1 {
            if parity ^ (s & 1) == 0 {
                continue;
            }
        } else {
            parity ^= s & 1;
        }
        f[u] = s as i8;
        u += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tide_fn_dsa_comm::shake::SHAKE256;
    use tide_fn_dsa_kgen::{KeyPairGenerator512, SIGN_KEY_SIZE_512};

    /// Falcon's scan, as written in Core and tide-fn-dsa.
    fn reference_cdt(r0: u64, r1: u64) -> i32 {
        let neg = (r0 >> 63) as u32;
        let mut f = ((r0 & !(1u64 << 63)).wrapping_sub(GAUSS[0]) >> 63) as u32;
        let r = r1 & !(1u64 << 63);
        let mut v = 0u32;
        for (k, &bound) in GAUSS.iter().enumerate().skip(1) {
            let t = ((r.wrapping_sub(bound) >> 63) ^ 1) as u32;
            v |= (k as u32) & (!(t & (f ^ 1))).wrapping_add(1);
            f |= t;
        }
        (v ^ (!neg).wrapping_add(1)).wrapping_add(neg) as i32
    }

    #[test]
    fn counting_cdt_matches_falcons_scan() {
        // Every table boundary, with and without the sign and top bits.
        let mut values: Vec<u64> = GAUSS
            .iter()
            .flat_map(|&g| [g.wrapping_sub(1), g, g + 1])
            .chain([0, u64::MAX >> 1, u64::MAX])
            .collect();
        values.extend(values.clone().iter().map(|v| v | 1 << 63));
        for &r0 in &values {
            for &r1 in &values {
                assert_eq!(cdt(r0, r1), reference_cdt(r0, r1), "{r0:#x} {r1:#x}");
            }
        }
        let mut lanes = SeparateLanes::new();
        lanes.reset(0, &[7; FALCON_KEYGEN_SEED_SIZE]);
        for _ in 0..200_000 {
            let (r0, r1) = (lanes.next(0), lanes.next(0));
            assert_eq!(cdt(r0, r1), reference_cdt(r0, r1));
        }
    }

    fn reproduces_shake256<L: Lanes>(slots: usize) {
        let shake = |byte| {
            let mut shake = SHAKE256::new();
            shake.inject(&[byte; FALCON_KEYGEN_SEED_SIZE]).unwrap();
            shake.flip().unwrap();
            shake
        };
        let mut lanes = L::new();
        let mut expected: Vec<_> = (0..slots)
            .map(|slot| {
                let byte = 0x5a + slot as u8;
                lanes.reset(slot, &[byte; FALCON_KEYGEN_SEED_SIZE]);
                shake(byte)
            })
            .collect();
        let read = |lanes: &mut L, expected: &mut [SHAKE256], slot: usize, count| {
            for _ in 0..count {
                let mut bytes = [0; 8];
                expected[slot].extract(&mut bytes).unwrap();
                assert_eq!(lanes.next(slot), u64::from_le_bytes(bytes));
            }
        };
        // Uneven reads, then enough from one slot to fill every other queue.
        for slot in 0..slots {
            read(&mut lanes, &mut expected, slot, 3 + 47 * slot);
        }
        read(&mut lanes, &mut expected, 0, 2 * QUEUE);
        for slot in 1..slots {
            read(&mut lanes, &mut expected, slot, QUEUE + 100);
        }
        // Reseeding one slot mid-stream leaves the others intact.
        lanes.reset(0, &[0x00; FALCON_KEYGEN_SEED_SIZE]);
        expected[0] = shake(0x00);
        for slot in 0..slots {
            read(&mut lanes, &mut expected, slot, 300 - 40 * slot);
        }
    }

    #[test]
    fn every_lane_source_reproduces_each_shake256_stream() {
        reproduces_shake256::<SharedLanes<4>>(4);
        reproduces_shake256::<SharedLanes<2>>(2);
        reproduces_shake256::<SeparateLanes>(2);
    }

    #[test]
    fn queue_push_handles_an_exact_fit_and_every_wrap() {
        let mut lanes = SharedLanes::<4>::new();
        lanes.state[3] = std::array::from_fn(|i| i as u64 + 1);
        for start in QUEUE - RATE_LANES..QUEUE {
            lanes.head[3] = start;
            lanes.tail[3] = start;
            lanes.push(3);
            assert_eq!(lanes.tail[3], start + RATE_LANES);
            for expected in 1..=RATE_LANES {
                assert_eq!(lanes.next(3), expected as u64, "start {start}");
            }
            assert_eq!(lanes.head[3], lanes.tail[3]);
        }
    }

    #[test]
    fn fixture_orders_requested_seeds_and_ignores_extra_records() {
        let seeds = fixture_seeds(2, 4);
        let completed = [1, 3, 2, 0]
            .into_iter()
            .map(|i| (seeds[i], [i as u8; VRFY_KEY_SIZE_512]));
        let records = in_seed_order(&seeds, 2, completed);
        assert_eq!(
            records,
            [
                (seeds[0], [0; VRFY_KEY_SIZE_512]),
                (seeds[1], [1; VRFY_KEY_SIZE_512])
            ]
        );
    }

    #[test]
    #[should_panic(expected = "duplicate or unknown preview seed")]
    fn fixture_rejects_a_duplicate_before_the_last_seed() {
        let seeds = fixture_seeds(2, 2);
        let completed = [0, 0, 1]
            .into_iter()
            .map(|i| (seeds[i], [0; VRFY_KEY_SIZE_512]));
        in_seed_order(&seeds, 2, completed);
    }

    #[test]
    #[should_panic(expected = "missing preview indexes [1]")]
    fn fixture_bounds_the_wait_for_a_missing_seed() {
        let seeds = fixture_seeds(2, 4);
        // Even if later seeds keep finishing, fail at the drain budget.
        let completed = (0..)
            .filter(|&i| i != 1)
            .map(|i| (seeds[i], [0; VRFY_KEY_SIZE_512]));
        in_seed_order(&seeds, 2, completed);
    }

    /// SHA-256 over `seed || public key` in seed order.
    fn mapping_digest(records: &[(Seed, Public)]) -> String {
        let mut digest = Sha256::new();
        for (seed, public) in records {
            digest.update(seed);
            digest.update(public);
        }
        hex::encode(digest.finalize())
    }

    #[test]
    fn preview_mapping_is_unchanged() {
        // Computed with the v0.2.3 pipelines.
        for mut preview in [
            Preview::Four(Pipeline::new()),
            Preview::Two(Pipeline::new()),
            Preview::Separate(Pipeline::new()),
        ] {
            assert_eq!(
                mapping_digest(&numbered(&mut preview, 256)),
                "85bc4896c28004f618299cac385f70ae55e08b64b2fd72dd2759df7c022f0860"
            );
        }
    }

    /// Time exactly RECORDS completions, then check the seed-ordered fixture.
    #[test]
    #[ignore = "release-mode benchmark"]
    fn preview_mapping_benchmark() {
        const RECORDS: usize = 8192;
        let measure = |name: &str, mut preview: Preview| {
            let slots = preview.slots();
            let seeds = fixture_seeds(RECORDS, slots);
            let mut completed = fixture_completions(&mut preview, &seeds);
            let mut output = vec![([0; FALCON_KEYGEN_SEED_SIZE], [0; VRFY_KEY_SIZE_512]); RECORDS];

            let start = std::time::Instant::now();
            for record in &mut output {
                *record = completed.next().unwrap();
            }
            let elapsed = start.elapsed().as_secs_f64();

            // Reuse the timed output. A few early seeds may still be in flight.
            let ordered = in_seed_order(&seeds, RECORDS, output.into_iter().chain(completed));
            assert_eq!(
                mapping_digest(&ordered),
                "ddb49ec43a82487977c04f5b6febd4ec19a0996cf44ec26c3b30c249d1fb0ce7"
            );
            println!(
                "{RECORDS} previews in {elapsed:.3} s, {:.0} previews/s on one thread ({name}, {}, {slots} slots)",
                RECORDS as f64 / elapsed,
                keccak::backend_name()
            );
        };
        let selected = Preview::new();
        let grouped = !matches!(selected, Preview::Separate(_));
        measure("selected", selected);
        if grouped {
            measure("separate states", Preview::Separate(Pipeline::new()));
        }
    }

    /// Flips one bit of one slot's stream, as a faulty grouped backend might.
    struct Faulty<const SLOT: usize>(Box<SharedLanes<4>>);

    impl<const SLOT: usize> Lanes for Faulty<SLOT> {
        fn new() -> Box<Self> {
            Box::new(Self(SharedLanes::new()))
        }
        fn reset(&mut self, slot: usize, seed: &Seed) {
            self.0.reset(slot, seed);
            self.0.state[slot][0] ^= u64::from(slot == SLOT);
        }
        fn next(&mut self, slot: usize) -> u64 {
            self.0.next(slot)
        }
    }

    #[cfg(all(target_arch = "x86_64", not(feature = "portable")))]
    #[test]
    fn avx2_sampler_matches_the_scalar_scan() {
        if !is_x86_feature_detected!("avx2") {
            println!("SKIP preview sampler: AVX2 not available");
            return;
        }
        let (mut a, mut b) = (SeparateLanes::new(), SeparateLanes::new());
        for seed in fixture_seeds(256, 0) {
            let (mut f, mut g) = ([0; N], [0; N]);
            a.reset(0, &seed);
            b.reset(0, &seed);
            // SAFETY: the only required target feature was just checked.
            unsafe { sample_avx2(&mut *a, 0, &mut f) };
            sample_from(0, &mut *b, 0, &mut g);
            assert_eq!(f, g);
            // The next draws agree only if both read the same number.
            assert_eq!(a.next(0), b.next(0));
        }
        println!("PASS preview sampler: AVX2");
    }

    #[test]
    fn self_test_covers_every_slot() {
        self_test().unwrap();
        let mut generator = KeyPairGenerator512::default();
        for (byte, known) in KNOWN.iter().enumerate() {
            let seed = [byte as u8; FALCON_KEYGEN_SEED_SIZE];
            let pair = crate::protocol::KeyPair::from_seed(&mut generator, &seed).unwrap();
            assert_eq!(Sha256::digest(pair.public())[..8], *known, "seed {byte}");
        }
        assert!(Pipeline::<SharedLanes<4>, 4>::new().reproduces_known_keys());
        assert!(Pipeline::<SharedLanes<2>, 2>::new().reproduces_known_keys());
        assert!(Pipeline::<SeparateLanes, 2>::new().reproduces_known_keys());
        assert!(!Pipeline::<Faulty<0>, 4>::new().reproduces_known_keys());
        assert!(!Pipeline::<Faulty<1>, 4>::new().reproduces_known_keys());
        assert!(!Pipeline::<Faulty<2>, 4>::new().reproduces_known_keys());
        assert!(!Pipeline::<Faulty<3>, 4>::new().reproduces_known_keys());
    }

    #[test]
    fn previews_match_exact_keygen() {
        let mut preview = Preview::new();
        let mut generator = KeyPairGenerator512::default();
        let mut secret = vec![0; SIGN_KEY_SIZE_512];
        let (mut exact, mut previewed) = ([0; VRFY_KEY_SIZE_512], [0; VRFY_KEY_SIZE_512]);
        let mut seed = [0; FALCON_KEYGEN_SEED_SIZE];
        let mut next_byte = 0;
        let mut fresh = |seed: &mut Seed| {
            *seed = [next_byte; FALCON_KEYGEN_SEED_SIZE];
            next_byte += 1;
            Ok(())
        };
        let (mut same, mut vectors) = (0, 0);
        for _ in 0..24 {
            preview.next(&mut fresh, &mut seed, &mut previewed).unwrap();
            generator
                .keygen_from_seed_pqclean(LOGN, &seed, &mut secret, &mut exact)
                .unwrap();
            same += (previewed == exact) as u32;
            // Seeds 0, 1 and 2 are the Core C keygen vectors in protocol.rs.
            if seed[0] <= 2 {
                assert_eq!(previewed, exact, "Core vector seed {}", seed[0]);
                vectors += 1;
            }
        }
        assert_eq!(vectors, 3);
        // The solver fails for the first passing pair of roughly 2% of seeds.
        assert!(same >= 22, "{same}/24 previews matched");
    }
}
