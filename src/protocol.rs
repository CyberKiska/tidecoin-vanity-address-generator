//! Mainnet sh(wpkh(Falcon-512)) and the v0.18.3 wallet import format.
use std::io;
use std::ops::RangeInclusive;

use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use tide_fn_dsa_comm::shake::SHAKE256;
use tide_fn_dsa_comm::{CryptoRng, FalconProfile, RngCore, RngError, codec, mq};
use tide_fn_dsa_kgen::{
    FALCON_KEYGEN_SEED_SIZE, FN_DSA_LOGN_512, KeyPairGenerator512, SIGN_KEY_SIZE_512,
    VRFY_KEY_SIZE_512,
};
use tide_fn_dsa_sign::{SIGNATURE_SIZE_512, SigningKey, SigningKey512};
use tide_fn_dsa_vrfy::{VerifyingKey, VerifyingKey512};
use zeroize::Zeroizing;

use crate::ripemd4;

#[cfg(all(
    not(feature = "portable"),
    any(
        all(
            target_arch = "aarch64",
            target_endian = "little",
            feature = "arm-sha2"
        ),
        all(target_arch = "x86_64", feature = "x86-sha2")
    )
))]
mod paired_sha2;
mod wif;

pub const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub const ADDRESS_LEN: usize = 34;
pub const SCRIPT_VERSION: u8 = 65;
const WIF_VERSION: u8 = 125;
const SCHEME: u8 = 7;
const N: usize = 1 << FN_DSA_LOGN_512;
pub const Q: u16 = 12289;
/// Candidate keys per seed: x^(2N) = 1 in Z[x]/(x^N + 1).
pub const ROTATIONS: usize = 2 * N;
const _: () = assert!(ROTATIONS.is_multiple_of(ripemd4::LANES));
pub type ScriptHash = [u8; 20];
pub type Address = [u8; ADDRESS_LEN];
pub type Public = [u8; VRFY_KEY_SIZE_512];
const KEY_HEADER: [u8; 2] = [SCHEME, FN_DSA_LOGN_512 as u8];
type Body = [u8; VRFY_KEY_SIZE_512 - 1];
const _: () = assert!(size_of::<Body>() == 896);

pub struct KeyPair {
    // Keep one allocation at a stable address even when transferring a winning pair.
    secret: Zeroizing<Box<[u8]>>,
    public: Public,
}

impl KeyPair {
    fn empty() -> Self {
        Self {
            secret: Zeroizing::new(vec![0; SIGN_KEY_SIZE_512].into_boxed_slice()),
            public: [0; VRFY_KEY_SIZE_512],
        }
    }

    /// Full Rust keygen using the PQClean sampling path, which retries internally
    /// until a pair passes. Core's different floating-point norm summation order
    /// can affect pair acceptance near the bound.
    pub fn from_seed(
        generator: &mut KeyPairGenerator512,
        seed: &[u8; FALCON_KEYGEN_SEED_SIZE],
    ) -> io::Result<Self> {
        let mut pair = Self::empty();
        generator
            .keygen_from_seed_pqclean(FN_DSA_LOGN_512, seed, &mut pair.secret, &mut pair.public)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(pair)
    }

    pub fn public(&self) -> &Public {
        &self.public
    }

    /// The key (f, x^k g) with F' = x^-k F. Its G' = h' F' equals G, and
    /// f G' - (x^k g)(x^-k F) = f G - g F = q, so no new NTRU solve is needed.
    /// A signed rotation keeps every coefficient's magnitude and every
    /// |g(zeta)|, so the norms, parity and Gram-Schmidt quality are unchanged.
    pub fn rotated(&self, k: usize) -> io::Result<Self> {
        if k >= ROTATIONS {
            return Err(io::Error::other("invalid rotation offset"));
        }
        let invalid = || io::Error::other("cannot decode the secret key to rotate it");
        let mut polys = Zeroizing::new([[0i8; N]; 4]);
        let [f, g, big_f, turned] = &mut *polys;
        decode_secret(&self.secret, f, g, big_f).ok_or_else(invalid)?;
        let mut pair = Self::empty();
        pair.secret[0] = self.secret[0];
        let mut at = 1;
        at += codec::trim_i8_encode(f, 6, &mut pair.secret[at..]).map_err(|_| invalid())?;
        rotate_small(g, k, turned);
        at += codec::trim_i8_encode(turned, 6, &mut pair.secret[at..]).map_err(|_| invalid())?;
        rotate_small(big_f, (ROTATIONS - k) % ROTATIONS, turned);
        codec::trim_i8_encode(turned, 8, &mut pair.secret[at..]).map_err(|_| invalid())?;
        let mut h = decode_public(&self.public).ok_or_else(invalid)?;
        let offset = k % N;
        h.rotate_right(offset);
        // The split separates coefficients that wrap around x^N = -1.
        // An additional N turns flips both signs.
        let (wrapped, straight) = h.split_at_mut(offset);
        for c in if k < N { wrapped } else { straight } {
            *c = (Q - *c) % Q;
        }
        encode_public(&h, &mut pair.public);
        Ok(pair)
    }

    pub fn verified_wif(&self, expected: &Address) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut sk = SigningKey512::decode(&self.secret)
            .ok_or_else(|| io::Error::other("Falcon secret-key validation failed"))?;
        let mut derived = [0; VRFY_KEY_SIZE_512];
        sk.to_verifying_key(&mut derived)
            .map_err(|e| io::Error::other(e.to_string()))?;
        if self.public != derived || &address(&script_hash(&derived)) != expected {
            return Err(io::Error::other(
                "public key or address disagrees with the secret key",
            ));
        }
        check_ntru_equation(&self.secret)
            .ok_or_else(|| io::Error::other("the secret key fails the NTRU equation"))?;
        sign_and_verify(&mut sk, &derived)?;
        wif::encode(&self.secret, &derived)
    }
}

/// Core's keygen ends by checking fG - gF = q, which the Rust solver omits.
/// Key decoding only range-checks G = gF/f mod q: F = 0 gives G = 0 and passes,
/// yet such a key cannot sign. Check the equation over the integers.
fn check_ntru_equation(secret: &[u8]) -> Option<()> {
    let logn = FN_DSA_LOGN_512;
    let mut polys = Zeroizing::new([[0i8; N]; 4]);
    let [f, g, big_f, big_g] = &mut *polys;
    decode_secret(secret, f, g, big_f)?;

    // G = h * F mod q with h = g / f, then require small coefficients.
    let mut ntt = Zeroizing::new([[0u16; N]; 2]);
    let [h, w] = &mut *ntt;
    mq::mqpoly_small_to_int(logn, g, h);
    mq::mqpoly_small_to_int(logn, f, w);
    mq::mqpoly_int_to_NTT(logn, h);
    mq::mqpoly_int_to_NTT(logn, w);
    mq::mqpoly_div_ntt(logn, h, w).then_some(())?;
    mq::mqpoly_small_to_int(logn, big_f, w);
    mq::mqpoly_int_to_NTT(logn, w);
    mq::mqpoly_mul_ntt(logn, w, h);
    mq::mqpoly_NTT_to_int(logn, w);
    mq::mqpoly_int_to_small(logn, w, big_g).then_some(())?;

    let mut d = Zeroizing::new([0i32; N]);
    ntru_product(f, g, big_f, big_g, &mut d);
    d[0] -= i32::from(Q);
    (d.iter().fold(0, |diff, &x| diff | x) == 0).then_some(())
}

/// Accumulate fG - gF in Z[x]/(x^N + 1). Split at the wrap so the two
/// contiguous loops can vectorize. Even full-range i8 inputs contribute at
/// most 2 * N products of magnitude 128^2 per coefficient.
fn ntru_product(f: &[i8; N], g: &[i8; N], big_f: &[i8; N], big_g: &[i8; N], d: &mut [i32; N]) {
    const _: () = assert!(2 * N * 128 * 128 + Q as usize <= i32::MAX as usize);
    for i in 0..N {
        let (wrapped, straight) = d.split_at_mut(i);
        let (a, b) = (i32::from(f[i]), i32::from(g[i]));
        for (j, c) in straight.iter_mut().enumerate() {
            *c += a * i32::from(big_g[j]) - b * i32::from(big_f[j]);
        }
        for (j, c) in wrapped.iter_mut().enumerate() {
            *c -= a * i32::from(big_g[N - i + j]) - b * i32::from(big_f[N - i + j]);
        }
    }
}

/// f, g and F from a raw Falcon-512 secret key, after its header byte.
fn decode_secret(
    secret: &[u8],
    f: &mut [i8; N],
    g: &mut [i8; N],
    big_f: &mut [i8; N],
) -> Option<()> {
    let j = 1 + codec::trim_i8_decode(secret.get(1..)?, f, 6).ok()?;
    let j = j + codec::trim_i8_decode(secret.get(j..)?, g, 6).ok()?;
    codec::trim_i8_decode(secret.get(j..)?, big_f, 8).ok()?;
    Some(())
}

/// x^k a in Z[x]/(x^N + 1), for k < 2N: coefficient i moves to i + k and
/// changes sign each time it passes x^N.
fn rotate_small(a: &[i8; N], k: usize, out: &mut [i8; N]) {
    for (i, &c) in a.iter().enumerate() {
        let j = (i + k) % ROTATIONS;
        out[j % N] = if j < N { c } else { -c };
    }
}

/// The public key's h, in [0, q).
pub fn decode_public(public: &Public) -> Option<[u16; N]> {
    let mut h = [0; N];
    (public[0] == FN_DSA_LOGN_512 as u8 && codec::modq_decode(&public[1..], &mut h).is_ok())
        .then_some(h)
}

fn encode_public(h: &[u16; N], public: &mut Public) {
    public[0] = FN_DSA_LOGN_512 as u8;
    codec::modq_encode(h, &mut public[1..]).expect("h has N coefficients below q");
}

/// h <- x h mod (x^N + 1, q).
fn times_x(h: &mut [u16; N]) {
    let top = h[N - 1];
    h.copy_within(..N - 1, 1);
    h[0] = (Q - top) % Q;
}

/// Every x^k h, k < ROTATIONS, from four encodings. Coefficient i of x^s v is
/// c[i - s], where c extends v with c[t + N] = -c[t], so x^s v is a window of
/// the sequence v, -v, v. Four 14-bit coefficients fill 7 bytes, so with
/// v = x^r h each x^(4m + r) h is a byte-aligned window of that encoding.
pub struct Rotations([[u8; 3 * N * 7 / 4]; 4]);

impl Rotations {
    pub fn new() -> Self {
        Self([[0; 3 * N * 7 / 4]; 4])
    }

    pub fn set(&mut self, h: &[u16; N]) {
        let (mut v, mut c) = (*h, [0; 3 * N]);
        for bytes in &mut self.0 {
            c[..N].copy_from_slice(&v);
            for (neg, &x) in c[N..2 * N].iter_mut().zip(&v) {
                *neg = (Q - x) % Q;
            }
            c[2 * N..].copy_from_slice(&v);
            codec::modq_encode(&c, bytes).expect("coefficients are below q");
            times_x(&mut v);
        }
    }

    fn body(&self, k: usize) -> &Body {
        let offset = 7 * (N / 2 - k / 4);
        self.0[k % 4][offset..]
            .first_chunk()
            .expect("a complete rotation window")
    }

    #[cfg(test)]
    fn encode(&self, k: usize, public: &mut Public) {
        public[0] = FN_DSA_LOGN_512 as u8;
        public[1..].copy_from_slice(self.body(k));
    }

    /// Two HASH160 operations on consecutive rotations, in ascending order.
    pub fn script_hashes(&self, start: usize) -> [ScriptHash; ripemd4::LANES] {
        debug_assert!(start <= ROTATIONS - ripemd4::LANES);
        let bodies = std::array::from_fn(|lane| self.body(start + lane));

        #[cfg(all(
            not(feature = "portable"),
            any(
                all(
                    target_arch = "aarch64",
                    target_endian = "little",
                    feature = "arm-sha2"
                ),
                all(target_arch = "x86_64", feature = "x86-sha2")
            )
        ))]
        if paired_sha2::available() {
            // SAFETY: all features required by the paired backend were just checked.
            return unsafe { paired_sha2::script_hashes(bodies) };
        }

        let keys = bodies.map(|body| {
            Sha256::new()
                .chain_update(KEY_HEADER)
                .chain_update(body)
                .finalize()
                .into()
        });
        let scripts = ripemd4::digest(&keys).map(|id| {
            let mut redeem = [0; 22];
            redeem[1] = 20;
            redeem[2..].copy_from_slice(&id);
            Sha256::digest(redeem).into()
        });
        ripemd4::digest(&scripts)
    }
}

/// Check the first and last batches against single-key hashing. Construct
/// the reference keys by multiplying by x, independent of the packed windows.
pub fn check_batch_hashing() -> io::Result<()> {
    let mut rotations = Rotations::new();
    let mut h = std::array::from_fn(|i| i as u16);
    rotations.set(&h);
    let mut key = [0; VRFY_KEY_SIZE_512];
    let mut offset = 0;
    for start in [0, ROTATIONS - ripemd4::LANES] {
        while offset < start {
            times_x(&mut h);
            offset += 1;
        }
        let hashes = rotations.script_hashes(start);
        for (hash, check) in hashes.iter().zip(checksums(&hashes)) {
            encode_public(&h, &mut key);
            if script_hash(&key) != *hash || checksum(hash) != check {
                return Err(io::Error::other(
                    "four-way hash or checksum self-test failed",
                ));
            }
            times_x(&mut h);
            offset += 1;
        }
    }
    Ok(())
}

/// Signs a fixed message in Tidecoin's strict Falcon-512 mode and checks the
/// signature with the separate verifier, which must also reject another message.
fn sign_and_verify(sk: &mut SigningKey512, public: &Public) -> io::Result<()> {
    let failed = || io::Error::other("the key pair failed its signing self-test");
    let vk = VerifyingKey512::decode(public).ok_or_else(failed)?;
    let mut rng = ShakeRng::new()?;
    let mut sig = [0; SIGNATURE_SIZE_512];
    let message = b"tdc-vanity export self-test";
    let len = sk
        .sign_falcon(&mut rng, FalconProfile::TidecoinStrict, message, &mut sig)
        .map_err(|_| failed())?;
    let sig = &sig[..len];
    let good = vk.verify_falcon(FalconProfile::TidecoinStrict, sig, message);
    let other = vk.verify_falcon(
        FalconProfile::TidecoinStrict,
        sig,
        b"tdc-vanity other message",
    );
    (good && !other).then_some(()).ok_or_else(failed)
}

/// SHAKE256 over 32 bytes from the OS, for the self-test signature's nonce
/// and sampler. The signature is discarded.
struct ShakeRng(Zeroizing<SHAKE256>);

impl ShakeRng {
    fn new() -> io::Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *seed).map_err(io::Error::other)?;
        let mut shake = Zeroizing::new(SHAKE256::new());
        shake
            .inject(&*seed)
            .map_err(|e| io::Error::other(e.to_string()))?;
        shake.flip().map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self(shake))
    }
}

impl RngCore for ShakeRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0
            .extract(dest)
            .expect("a flipped SHAKE256 always extracts");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ShakeRng {}

pub fn script_hash(public: &Public) -> ScriptHash {
    // CPubKey::GetID hashes all 898 bytes, including both the scheme and Falcon headers.
    let sha = Sha256::new()
        .chain_update([SCHEME])
        .chain_update(public)
        .finalize();
    let mut redeem = [0; 22];
    redeem[1] = 20;
    redeem[2..].copy_from_slice(&Ripemd160::digest(sha));
    Ripemd160::digest(Sha256::digest(redeem)).into()
}

/// The four Base58Check bytes interpreted as the low word of the payload.
pub fn checksum(hash: &ScriptHash) -> u32 {
    let mut input = [0; 21];
    input[0] = SCRIPT_VERSION;
    input[1..].copy_from_slice(hash);
    let digest = Sha256::digest(Sha256::digest(input));
    u32::from_be_bytes(digest[..4].try_into().expect("SHA-256 digest has 32 bytes"))
}

/// Checksums for four short postfix comparisons without a selective prefix.
pub fn checksums(hashes: &[ScriptHash; ripemd4::LANES]) -> [u32; ripemd4::LANES] {
    #[cfg(all(
        not(feature = "portable"),
        any(
            all(
                target_arch = "aarch64",
                target_endian = "little",
                feature = "arm-sha2"
            ),
            all(target_arch = "x86_64", feature = "x86-sha2")
        )
    ))]
    if paired_sha2::available() {
        // SAFETY: all features required by the paired backend were just checked.
        return unsafe { paired_sha2::checksums(*hashes) };
    }
    hashes.each_ref().map(checksum)
}

pub fn address(hash: &ScriptHash) -> Address {
    let mut bytes = [0; ADDRESS_LEN];
    let len = bs58::encode(hash)
        .with_check_version(SCRIPT_VERSION)
        .onto(&mut bytes[..])
        .expect("a version-65 address occupies 34 Base58 digits");
    debug_assert_eq!(len, bytes.len());
    bytes
}

/// Conservative script-hash bounds for a literal prefix. Only the two boundary
/// hash values can depend on the checksum. Always check the final text on a hit.
pub fn prefix_bounds(prefix: &[u8]) -> Option<RangeInclusive<ScriptHash>> {
    fn endpoint(prefix: &[u8], fill: u8) -> Option<[u8; 25]> {
        let mut text = [fill; ADDRESS_LEN];
        text[..prefix.len()].copy_from_slice(prefix);
        let mut bytes = [0; 25];
        (bs58::decode(text).onto(&mut bytes[..]).ok()? == bytes.len()).then_some(bytes)
    }
    let lo = endpoint(prefix, b'1')?;
    let hi = endpoint(prefix, b'z')?;
    if hi[0] < SCRIPT_VERSION || lo[0] > SCRIPT_VERSION {
        return None;
    }
    let first = if lo[0] == SCRIPT_VERSION {
        lo[1..21].try_into().ok()?
    } else {
        [0; 20]
    };
    let last = if hi[0] == SCRIPT_VERSION {
        hi[1..21].try_into().ok()?
    } else {
        [255; 20]
    };
    Some(first..=last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_keys_match_core_c_keygen() {
        // SHA-256 of raw encoded keys from Core crypto_sign_keypair_deterministic.
        let vectors = [
            (
                0,
                "049a39503b551ae8695c1ff40a16f12e7a40df3a1b666dd25f2c95a182487440",
                "e18d9980ecd7dc95d2ef4c65be1101e7657433dd3ecaffb8b78e68935669581d",
            ),
            (
                1,
                "21d87d4443761e214c23ca99028081670b1656a789bfa955dcd0a4ecfc3754cc",
                "c24cb48c546579fe40bfe592a97beb442fd8a748dfa9b83523639ffc2d949dce",
            ),
            (
                2,
                "54a1e2ce62e64f685fda7da25652a2fef700f40581d43e27d2a8ee685a4b75a8",
                "f060912dedd19446e15a2f4acb835ff715030f7236e259f4de19752272a40cf5",
            ),
        ];
        let mut generator = KeyPairGenerator512::default();
        let mut pair = KeyPair::empty();
        for (byte, pk, sk) in vectors {
            generator
                .keygen_from_seed_pqclean(
                    FN_DSA_LOGN_512,
                    &[byte; 48],
                    &mut pair.secret,
                    &mut pair.public,
                )
                .unwrap();
            assert_eq!(hex::encode(Sha256::digest(pair.public)), pk);
            assert_eq!(hex::encode(Sha256::digest(&*pair.secret)), sk);
        }
    }

    #[test]
    fn rotations_cycle_through_distinct_public_keys() {
        let mut generator = KeyPairGenerator512::default();
        let pair = KeyPair::from_seed(&mut generator, &[4; FALCON_KEYGEN_SEED_SIZE]).unwrap();
        let start = decode_public(pair.public()).unwrap();
        let mut h = start;
        let mut seen = std::collections::HashSet::new();
        let mut public = [0; VRFY_KEY_SIZE_512];
        let mut windows = Rotations::new();
        windows.set(&start);
        let mut window = [0; VRFY_KEY_SIZE_512];
        for k in 0..ROTATIONS {
            encode_public(&h, &mut public);
            windows.encode(k, &mut window);
            assert_eq!(window, public, "window {k} differs from encoding x^{k} h");
            assert!(seen.insert(public), "rotation {k} repeats a public key");
            times_x(&mut h);
        }
        assert_eq!(h, start, "x^2N must be 1");
        // x^N = -1.
        for _ in 0..N {
            times_x(&mut h);
        }
        assert!(h.iter().zip(&start).all(|(&a, &b)| (a + b) % Q == 0));
    }

    #[test]
    fn batches_match_single_key_hashes() {
        check_batch_hashing().unwrap();
        let mut windows = Rotations::new();
        // Include zeros (which must negate to zero), q-1 and wrap boundaries.
        let mut h = std::array::from_fn(|i| match i % 3 {
            0 => 0,
            1 => Q - 1,
            _ => i as u16,
        });
        windows.set(&h);
        let mut public = [0; VRFY_KEY_SIZE_512];
        for start in (0..ROTATIONS).step_by(ripemd4::LANES) {
            for hash in windows.script_hashes(start) {
                encode_public(&h, &mut public);
                assert_eq!(hash, script_hash(&public));
                times_x(&mut h);
            }
        }
    }

    #[test]
    #[ignore = "release-mode differential check of 65,536 script hashes"]
    fn batch_hash_corpus() {
        let mut generator = KeyPairGenerator512::default();
        let mut windows = Rotations::new();
        let mut public = [0; VRFY_KEY_SIZE_512];
        let mut digest = Sha256::new();
        for byte in 0..64 {
            let pair =
                KeyPair::from_seed(&mut generator, &[byte; FALCON_KEYGEN_SEED_SIZE]).unwrap();
            windows.set(&decode_public(pair.public()).unwrap());
            for start in (0..ROTATIONS).step_by(ripemd4::LANES) {
                let hashes = windows.script_hashes(start);
                assert_eq!(checksums(&hashes), hashes.each_ref().map(checksum));
                for (lane, hash) in hashes.iter().enumerate() {
                    windows.encode(start + lane, &mut public);
                    assert_eq!(*hash, script_hash(&public));
                    digest.update(hash);
                }
            }
        }
        // SHA-256 of the v0.2.0 reference hashes in seed and rotation order.
        assert_eq!(
            hex::encode(digest.finalize()),
            "2718f15e2bf814b0bd38846665ddf1ab061f5bc680a86be584173d76d6ba704d"
        );
    }

    #[test]
    #[ignore = "release-mode signing and WIF round trips for 2,048 rotations"]
    fn every_batch_lane_exports_the_expected_spending_key() {
        let mut generator = KeyPairGenerator512::default();
        let mut windows = Rotations::new();
        let mut digest = Sha256::new();
        const SEPARATOR: usize = 1 + SIGN_KEY_SIZE_512;
        const BODY: usize = SEPARATOR + 1 + VRFY_KEY_SIZE_512;
        let mut decoded = Zeroizing::new([0; BODY + 4]);
        for byte in [0, 1] {
            let base =
                KeyPair::from_seed(&mut generator, &[byte; FALCON_KEYGEN_SEED_SIZE]).unwrap();
            windows.set(&decode_public(base.public()).unwrap());
            for start in (0..ROTATIONS).step_by(ripemd4::LANES) {
                for (lane, hash) in windows.script_hashes(start).iter().enumerate() {
                    let pair = base.rotated(start + lane).unwrap();
                    let addr = address(hash);
                    let wif = pair.verified_wif(&addr).unwrap();
                    let n = bs58::decode(&wif[..])
                        .with_check(Some(WIF_VERSION))
                        .onto(&mut decoded[..])
                        .unwrap();
                    assert_eq!(n, BODY);
                    assert!(decoded[1..SEPARATOR] == pair.secret[..]);
                    assert_eq!(decoded[SEPARATOR], 1);
                    assert_eq!(&decoded[SEPARATOR + 1..BODY], pair.public());
                    digest.update(addr);
                }
            }
        }
        // v0.2.0, concatenated Base58 addresses in seed and rotation order.
        assert_eq!(
            hex::encode(digest.finalize()),
            "fc183d092db80dd43a5edb18c79034370349d050e2f868f780ac468bf59119ed"
        );
    }

    #[test]
    fn integer_product_matches_negacyclic_convolution() {
        // Compare every output coefficient with the unsplit integer formula.
        // Exercise both signs and the largest possible inputs.
        for [f, g, big_f, big_g] in [
            [[-128; N], [127; N], [127; N], [-128; N]],
            [[127; N], [-128; N], [-128; N], [-128; N]],
            std::array::from_fn(|j| {
                std::array::from_fn(|i| ((i * i + i * (2 * j + 3) + j * 73) % 256) as u8 as i8)
            }),
        ] {
            let mut d = [0; N];
            ntru_product(&f, &g, &big_f, &big_g, &mut d);
            let mut reference = [0i64; N];
            for i in 0..N {
                for j in 0..N {
                    let t = i64::from(f[i]) * i64::from(big_g[j])
                        - i64::from(g[i]) * i64::from(big_f[j]);
                    reference[(i + j) % N] += if i + j < N { t } else { -t };
                }
            }
            assert_eq!(d.map(i64::from), reference);
        }
    }

    #[test]
    fn rotated_keys_are_valid_exportable_pairs() {
        let mut generator = KeyPairGenerator512::default();
        for byte in [0, 1, 2, 9] {
            let pair =
                KeyPair::from_seed(&mut generator, &[byte; FALCON_KEYGEN_SEED_SIZE]).unwrap();
            let mut h = decode_public(pair.public()).unwrap();
            let mut expected = [0; VRFY_KEY_SIZE_512];
            assert!(pair.rotated(ROTATIONS).is_err());
            assert!(pair.rotated(usize::MAX).is_err());
            for k in 0..ROTATIONS {
                let rotated = pair.rotated(k).unwrap();
                encode_public(&h, &mut expected);
                assert_eq!(rotated.public(), &expected, "seed {byte} rotation {k}");
                if [0, 1, 2, 255, 511, 512, 513, 700, 1023].contains(&k) {
                    // Decodes, re-derives h, satisfies fG - gF = q, signs and verifies.
                    let addr = address(&script_hash(rotated.public()));
                    rotated.verified_wif(&addr).unwrap();
                    assert_eq!(
                        k == 0,
                        rotated.secret == pair.secret,
                        "seed {byte} rotation {k}"
                    );
                }
                times_x(&mut h);
            }
        }
        println!("PASS rotated keys: re-derived, NTRU equation, strict Falcon sign/verify");
    }

    #[test]
    fn signing_self_test_rejects_a_foreign_public_key() {
        let mut generator = KeyPairGenerator512::default();
        let a = KeyPair::from_seed(&mut generator, &[0; FALCON_KEYGEN_SEED_SIZE]).unwrap();
        let b = KeyPair::from_seed(&mut generator, &[1; FALCON_KEYGEN_SEED_SIZE]).unwrap();
        let mut sk = SigningKey512::decode(&a.secret).unwrap();
        sign_and_verify(&mut sk, a.public()).unwrap();
        assert!(sign_and_verify(&mut sk, b.public()).is_err());
    }

    #[test]
    fn core_script_destination_vector() {
        let hash = hex::decode("373b819a068f32b7a6b38b6b38729647cfde01c2").unwrap();
        assert_eq!(
            &address(&hash.try_into().unwrap()),
            b"TF1FTBDCgzZVe9wyCgqTMch7CgSMam5PbF"
        );
    }

    #[test]
    fn core_legacy_wif_and_wrapped_address() {
        let mut f = include_str!("../tests/data/core-legacy-falcon512.txt")
            .lines()
            .skip(1);
        let mut pair = KeyPair::empty();
        hex::decode_to_slice(f.next().unwrap(), &mut pair.secret).unwrap();
        let prefixed = hex::decode(f.next().unwrap()).unwrap();
        assert_eq!(prefixed[0], SCHEME);
        pair.public.copy_from_slice(&prefixed[1..]);
        let addr = address(&script_hash(&pair.public));
        assert_eq!(&addr, b"TDGs8UFaMRu5Ru8hBAE7SNkwrtYXBaFXHU");
        assert_eq!(
            pair.verified_wif(&addr).unwrap().as_slice(),
            f.next().unwrap().as_bytes()
        );
        let mut wrong_address = addr;
        wrong_address[1] ^= 1;
        assert!(pair.verified_wif(&wrong_address).is_err());
        pair.public[20] ^= 1;
        assert!(
            pair.verified_wif(&address(&script_hash(&pair.public)))
                .is_err()
        );
        pair.public[20] ^= 1;

        // F = 0 keeps h = g/f and yields G = 0, which key decoding accepts.
        pair.secret[1 + 384 + 384..].fill(0);
        let mut derived = [0; VRFY_KEY_SIZE_512];
        SigningKey512::decode(&pair.secret)
            .unwrap()
            .to_verifying_key(&mut derived)
            .unwrap();
        assert_eq!(derived, pair.public);
        assert!(pair.verified_wif(&addr).is_err());

        #[cfg(target_arch = "x86_64")]
        let avx2 = tide_fn_dsa_comm::has_avx2();
        #[cfg(not(target_arch = "x86_64"))]
        let avx2 = false;
        let decoder = if avx2 { "AVX2" } else { "portable" };
        println!("PASS Falcon WIF validation: {decoder} key decoder");
    }
}
