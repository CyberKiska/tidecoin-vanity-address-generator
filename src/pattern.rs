use crate::protocol::{
    ADDRESS_LEN, ALPHABET, Address, SCRIPT_VERSION, ScriptHash, address, checksum, checksums,
    prefix_bounds,
};
use crate::ripemd4::LANES;
use std::ops::RangeInclusive;

/// 58^7 divides the contribution of any more significant Base58 digits.
/// A seven-digit residue also determines all shorter suffix residues.
const TAIL_DIGITS: usize = 7;
const MAX_MODULUS: u64 = 58u64.pow(TAIL_DIGITS as u32);

/// Value of version || hash || 00000000 modulo every 58^d for d <= 7,
/// up to a multiple of 58^7. Derive the weights once, in big-endian order.
/// Ten 16-bit terms and the version fit in u64 even before reduction.
fn hash_term(hash: &ScriptHash) -> u64 {
    const _: () = assert!(MAX_MODULUS <= (u64::MAX - u32::MAX as u64) / (10 * u16::MAX as u64 + 1));
    const WEIGHTS: [u64; 11] = {
        let mut weights = [0; 11];
        let mut power = (1u64 << 32) % MAX_MODULUS;
        let mut i = 10;
        while i > 0 {
            weights[i] = power;
            power = (power << 16) % MAX_MODULUS;
            i -= 1;
        }
        weights[0] = SCRIPT_VERSION as u64 * power % MAX_MODULUS;
        weights
    };
    let mut sum = WEIGHTS[0];
    for (word, weight) in hash.as_chunks::<2>().0.iter().zip(&WEIGHTS[1..]) {
        sum += u64::from(u16::from_be_bytes(*word)) * weight;
    }
    sum
}

/// Refuse patterns whose estimated address trials per match exceed this limit.
/// A pattern that no checksummed address matches has a much higher estimate.
pub const MAX_EXPECTED_ATTEMPTS: f64 = 18_446_744_073_709_551_616.0;

pub struct Pattern {
    prefix: Vec<u8>,
    postfix: Vec<u8>,
    range: RangeInclusive<ScriptHash>,
    /// 58^d and the value of the postfix's last d digits.
    tail: (u64, u64),
}

impl Pattern {
    pub fn new(prefix: &str, postfix: &str) -> Result<Self, &'static str> {
        if prefix.is_empty() && postfix.is_empty() {
            return Err("supply a nonempty --prefix or --postfix");
        }
        if prefix.len() > ADDRESS_LEN || postfix.len() > ADDRESS_LEN {
            return Err("a mainnet T address is 34 characters long");
        }
        if !prefix
            .bytes()
            .chain(postfix.bytes())
            .all(|b| ALPHABET.contains(&b))
        {
            return Err(
                "patterns must use case-sensitive Bitcoin Base58 characters (no 0, O, I, or l)",
            );
        }
        let prefix = if prefix.is_empty() {
            b"T".as_slice()
        } else {
            prefix.as_bytes()
        };
        if prefix[0] != b'T' {
            return Err("the literal mainnet address prefix must start with T");
        }
        let postfix = postfix.as_bytes();
        let mut mask = [0; ADDRESS_LEN];
        mask[..prefix.len()].copy_from_slice(prefix);
        for (slot, &ch) in mask[ADDRESS_LEN - postfix.len()..].iter_mut().zip(postfix) {
            if *slot != 0 && *slot != ch {
                return Err("prefix and postfix conflict where they overlap");
            }
            *slot = ch;
        }
        let prefix_len = mask.iter().position(|&b| b == 0).unwrap_or(ADDRESS_LEN);
        let prefix = mask[..prefix_len].to_vec();
        let range =
            prefix_bounds(&prefix).ok_or("prefix is outside the mainnet T address range")?;
        // The last d digits of an address are its payload modulo 58^d.
        let tail = postfix[postfix.len().saturating_sub(TAIL_DIGITS)..]
            .iter()
            .fold((1, 0), |(modulus, value), &ch| {
                let digit = ALPHABET
                    .iter()
                    .position(|&a| a == ch)
                    .expect("checked above");
                (modulus * 58, value * 58 + digit as u64)
            });
        Ok(Self {
            prefix,
            postfix: postfix.to_vec(),
            range,
            tail,
        })
    }

    /// Estimated address trials per match. The prefix odds are the width of its
    /// script-hash interval. Trailing digits carry the checksum, so each free
    /// suffix digit is close to uniform.
    pub fn expected_attempts(&self) -> f64 {
        let (lo, hi) = (self.range.start(), self.range.end());
        let mut width = [0u8; 20];
        let mut borrow = 0;
        for i in (0..20).rev() {
            let d = hi[i] as i16 - lo[i] as i16 - borrow;
            borrow = (d < 0) as i16;
            width[i] = (d + 256 * borrow) as u8;
        }
        let width = width.iter().fold(0.0, |acc, &b| acc * 256.0 + b as f64) + 1.0;
        let free_suffix = self.postfix.len().min(ADDRESS_LEN - self.prefix.len());
        2f64.powi(160) / width * 58f64.powi(free_suffix as i32)
    }

    /// Select the first match in rotation order. If every hash needs its
    /// checksum we can hash them in pairs. With a selective prefix or a
    /// long suffix, let the cheap numeric checks reject most hashes first.
    pub fn first_match(&self, hashes: &[ScriptHash; LANES]) -> Option<(usize, Address)> {
        let (modulus, value) = self.tail;
        if self.prefix.len() == 1 && (2..=u64::from(u32::MAX)).contains(&modulus) {
            let checks = checksums(hashes);
            for (lane, (hash, check)) in hashes.iter().zip(checks).enumerate() {
                if (hash_term(hash) + u64::from(check)) % modulus == value
                    && let Some(addr) = self.confirm(hash)
                {
                    return Some((lane, addr));
                }
            }
            return None;
        }
        hashes
            .iter()
            .enumerate()
            .find_map(|(lane, hash)| Some((lane, self.candidate(hash)?)))
    }

    pub fn candidate(&self, hash: &ScriptHash) -> Option<Address> {
        if !self.range.contains(hash) || !self.tail_matches(hash) {
            return None;
        }
        self.confirm(hash)
    }

    fn confirm(&self, hash: &ScriptHash) -> Option<Address> {
        let text = address(hash);
        (text.starts_with(&self.prefix) && text.ends_with(&self.postfix)).then_some(text)
    }

    /// Necessary for a postfix match, without Base58 encoding.
    fn tail_matches(&self, hash: &ScriptHash) -> bool {
        let (modulus, value) = self.tail;
        if modulus == 1 {
            return true;
        }
        let base = hash_term(hash);
        if modulus <= u64::from(u32::MAX) {
            return (base + u64::from(checksum(hash))) % modulus == value;
        }

        // Six or more digits give a modulus larger than the entire checksum
        // range. There can be at most one possible checksum. Most hashes have
        // none, so skip the two SHA-256 evaluations for them.
        let residue = base % modulus;
        let required = if value >= residue {
            value - residue
        } else {
            value + modulus - residue
        };
        required <= u64::from(u32::MAX) && required == u64::from(checksum(hash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_preserve_prefixes_and_overlapping_suffixes() {
        for hash in [[0; 20], [0xff; 20], [42; 20], [0x80; 20]] {
            let encoded = address(&hash);
            let s = std::str::from_utf8(&encoded).unwrap();
            for n in 1..=ADDRESS_LEN {
                let pattern = Pattern::new(&s[..n], "").unwrap();
                assert_eq!(pattern.candidate(&hash), Some(encoded));
                let overlap = Pattern::new(&s[..n], &s[n - 1..]).unwrap();
                assert_eq!(overlap.candidate(&hash), Some(encoded));
            }
            let suffix = Pattern::new("", &s[2..]).unwrap();
            assert_eq!(suffix.candidate(&hash), Some(encoded));
        }
    }

    #[test]
    fn tail_arithmetic_agrees_with_base58() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut hash = [0; 20];
        for _ in 0..2_000 {
            for b in &mut hash {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *b = (state >> 56) as u8;
            }
            // Reference the original byte-at-a-time reduction as well as the
            // independent Base58Check encoder. Cover every supported modulus.
            let mut bytes = [0u8; 25];
            bytes[0] = SCRIPT_VERSION;
            bytes[1..21].copy_from_slice(&hash);
            bytes[21..].copy_from_slice(&checksum(&hash).to_be_bytes());
            let encoded = address(&hash);
            let s = std::str::from_utf8(&encoded).unwrap();
            for d in 1..=TAIL_DIGITS {
                let m = 58u64.pow(d as u32);
                let expected = bytes.iter().fold(0, |r, &b| (r * 256 + u64::from(b)) % m);
                assert_eq!(
                    (hash_term(&hash) + u64::from(checksum(&hash))) % m,
                    expected
                );
            }
            let own = (1..=10).map(|d| &s[ADDRESS_LEN - d..]);
            for postfix in own.chain([
                "1",
                "z",
                "zz",
                "abc",
                "Tide",
                "11111",
                "x9zzz1",
                "zzzzzzz",
                "123456789",
            ]) {
                let pattern = Pattern::new("", postfix).unwrap();
                let tail = &postfix[postfix.len().saturating_sub(TAIL_DIGITS)..];
                assert_eq!(
                    pattern.tail_matches(&hash),
                    s.ends_with(tail),
                    "{s} / {postfix}"
                );
            }
        }
    }

    #[test]
    fn batch_preserves_first_literal_match_for_every_suffix_length() {
        for byte in 0u8..64 {
            let hashes = std::array::from_fn(|i| [byte.wrapping_add(i as u8); 20]);
            let texts = hashes.each_ref().map(address);
            for addr in &texts {
                let s = std::str::from_utf8(addr).unwrap();
                for d in 0..=ADDRESS_LEN {
                    let suffix = &s[ADDRESS_LEN - d..];
                    for prefix in [&s[..1], &s[..3]] {
                        let p = Pattern::new(prefix, suffix).unwrap();
                        let expected = texts
                            .iter()
                            .enumerate()
                            .find(|(_, text)| {
                                text.starts_with(prefix.as_bytes())
                                    && text.ends_with(suffix.as_bytes())
                            })
                            .map(|(lane, text)| (lane, *text));
                        assert_eq!(p.first_match(&hashes), expected);
                    }
                }
            }
            // Force ties in a single batch.
            let p = Pattern::new("", std::str::from_utf8(&texts[2][32..]).unwrap()).unwrap();
            assert_eq!(p.first_match(&[hashes[2]; LANES]), Some((0, texts[2])));
        }
    }

    #[test]
    fn rejects_invalid_and_infeasible_patterns() {
        for (p, s) in [
            ("", ""),
            ("TE0", ""),
            ("", "l"),
            ("", "é"),
            ("TA", &"z".repeat(33)),
            ("T1", ""),
            ("Tz", ""),
            ("A", ""),
            ("", &"a".repeat(35)),
            ("TDGs8UFaMRu5Ru8hBAE7SNkwrtYXBaFXHV", ""),
            ("T", "Gs8UFaMRu5Ru8hBAE7SNkwrtYXBaFXHV"),
            ("T", &"1".repeat(30)),
            ("TDGs8UFaMRu5Ru8hBAE7", ""),
        ] {
            let feasible = Pattern::new(p, s)
                .is_ok_and(|pattern| pattern.expected_attempts() <= MAX_EXPECTED_ATTEMPTS);
            assert!(!feasible, "accepted {p} / {s}");
        }
    }

    #[test]
    fn expected_attempts_match_pattern_odds() {
        let expected = |p, s| Pattern::new(p, s).unwrap().expected_attempts();
        assert_eq!(expected("T", ""), 1.0);
        assert_eq!(expected("", "zz"), 58.0 * 58.0);
        // Second digits '9' through 'Y' share the version-65 interval.
        assert!((23.0..23.7).contains(&expected("TD", "")));
        assert!((23.0 * 58.0..23.7 * 58.0).contains(&expected("TD", "7")));
        // Overlapping parts are scored once, as the merged address.
        let full = "TDGs8UFaMRu5Ru8hBAE7SNkwrtYXBaFXHU";
        assert_eq!(expected(&full[..20], &full[18..]), expected(full, ""));
    }

    #[test]
    fn prefix_and_postfix_are_literal_and_anchored() {
        let hash = [42; 20];
        let addr = address(&hash);
        let s = std::str::from_utf8(&addr).unwrap();
        assert!(
            Pattern::new(&s[..3], &s[32..])
                .unwrap()
                .candidate(&hash)
                .is_some()
        );
        let middle = (2..32)
            .map(|i| &s[i..i + 2])
            .find(|part| !s.ends_with(part))
            .unwrap();
        assert!(Pattern::new("", middle).unwrap().candidate(&hash).is_none());
    }
}
