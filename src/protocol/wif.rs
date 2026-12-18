//! Fixed-width Base58Check conversion for Tidecoin's legacy Falcon WIF.
//! Encode in base 58^5, then reverse the conversion in base 2^32 before
//! returning the text. Keep both representations in zeroizing storage.

use super::{ALPHABET, Public, SIGN_KEY_SIZE_512, VRFY_KEY_SIZE_512, WIF_VERSION};
use sha2::{Digest, Sha256};
use std::io;
use zeroize::Zeroizing;

const MARKER: usize = 1 + SIGN_KEY_SIZE_512;
const PAYLOAD: usize = MARKER + 1 + VRFY_KEY_SIZE_512;
const BYTES: usize = PAYLOAD + 4;
// Version 125 fixes the size. 58^2982 < 125 * 256^2183 and
// 126 * 256^2183 < 58^2983. The endpoint test also checks this with bs58.
const DIGITS: usize = 2983;
const GROUP: usize = 5;
const RADIX: u64 = 58u64.pow(GROUP as u32);
const _: () = assert!(WIF_VERSION == 125 && BYTES == 2184);
const _: () = assert!(RADIX >= 1 << 29 && RADIX < 1 << 30);

pub(super) fn encode(secret: &[u8], public: &Public) -> io::Result<Zeroizing<Vec<u8>>> {
    if secret.len() != SIGN_KEY_SIZE_512 {
        return Err(io::Error::other("invalid signing key length for WIF"));
    }
    let mut bytes = Zeroizing::new([0; BYTES]);
    bytes[0] = WIF_VERSION;
    bytes[1..MARKER].copy_from_slice(secret);
    bytes[MARKER] = 1;
    bytes[MARKER + 1..PAYLOAD].copy_from_slice(public);
    let mut first = Zeroizing::new([0u8; 32]);
    let mut second = Zeroizing::new([0u8; 32]);
    Sha256::new()
        .chain_update(&bytes[..PAYLOAD])
        .finalize_into((&mut *first).into());
    Sha256::new()
        .chain_update(&first[..])
        .finalize_into((&mut *second).into());
    bytes[PAYLOAD..].copy_from_slice(&second[..4]);

    let mut text = Zeroizing::new(vec![0; DIGITS]);
    if !to_base58(&bytes, &mut text) || !matches_bytes(&text, &bytes) {
        return Err(io::Error::other(
            "legacy WIF conversion failed its round trip",
        ));
    }
    Ok(text)
}

// Map 0..57 to the six contiguous ASCII runs. Avoid indexing a table with
// secret digits. The reverse check below uses the literal alphabet.
fn symbol(d: u8) -> u8 {
    b'1' + d
        + 7 * u8::from(d >= 9)
        + u8::from(d >= 17)
        + u8::from(d >= 22)
        + 6 * u8::from(d >= 33)
        + u8::from(d >= 44)
}

fn to_base58(bytes: &[u8; BYTES], text: &mut [u8]) -> bool {
    let mut limbs = Zeroizing::new([0u32; DIGITS.div_ceil(GROUP)]);
    let mut overflow = 0;
    for (i, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        // Accumulate 32 bits at a time. Each limb stores at least 29 bits.
        // The largest intermediate is RADIX * 2^32 - 1, below 2^62.
        let mut carry = u64::from(u32::from_be_bytes(*chunk));
        let used = ((i + 1) * 32).div_ceil(29).min(limbs.len());
        for limb in &mut limbs[..used] {
            let value = (u64::from(*limb) << 32) | carry;
            *limb = (value % RADIX) as u32;
            carry = value / RADIX;
        }
        overflow |= carry;
    }
    for (group, &limb) in text.rchunks_mut(GROUP).zip(limbs.iter()) {
        let mut value = limb;
        for ch in group.iter_mut().rev() {
            *ch = symbol((value % 58) as u8);
            value /= 58;
        }
        overflow |= u64::from(value);
    }
    overflow == 0
}

/// Check all version, key, marker and checksum bytes. The loop bounds are
/// derived only from the public dimensions of the format.
fn matches_bytes(text: &[u8], expected: &[u8; BYTES]) -> bool {
    if text.len() != DIGITS {
        return false;
    }
    let mut words = Zeroizing::new([0u32; BYTES / 4]);
    let mut diff = 0u64;
    let mut digits = 0;
    for group in text.rchunks(GROUP).rev() {
        let mut carry = 0;
        for &ch in group {
            // One-based to distinguish an invalid character from '1'.
            let digit = ALPHABET
                .iter()
                .enumerate()
                .fold(0u32, |v, (i, &b)| v | ((i as u32 + 1) * u32::from(b == ch)));
            diff |= u64::from(digit == 0);
            carry = carry * 58 + u64::from(digit.saturating_sub(1));
        }
        digits += group.len();
        // Each digit needs at most six bits. The first group may be short
        // and multiplies zero. Every subsequent group has five digits.
        let used = (digits * 6).div_ceil(32).min(words.len());
        for word in &mut words[..used] {
            let value = u64::from(*word) * RADIX + carry;
            *word = value as u32;
            carry = value >> 32;
        }
        diff |= carry;
    }
    for (&word, chunk) in words.iter().zip(expected.as_chunks::<4>().0.iter().rev()) {
        diff |= u64::from(word ^ u32::from_be_bytes(*chunk));
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_state_is_zeroized_and_key_length_is_fixed() {
        fn check<T: zeroize::ZeroizeOnDrop>() {}
        check::<Sha256>();
        let public = [0; VRFY_KEY_SIZE_512];
        assert!(encode(&[0; SIGN_KEY_SIZE_512 - 1], &public).is_err());
        assert!(encode(&[0; SIGN_KEY_SIZE_512 + 1], &public).is_err());
    }

    #[test]
    fn alphabet_matches_base58() {
        for (d, &ch) in ALPHABET.iter().enumerate() {
            assert_eq!(symbol(d as u8), ch);
        }
    }

    #[test]
    fn full_width_conversion_matches_bs58_and_rejects_damage() {
        let mut text = [0; DIGITS];
        let mut expected = [0; DIGITS];
        for fill in [0, 255, 1, 0x80, 0x55, 0xaa] {
            let mut data = [fill; BYTES];
            data[0] = WIF_VERSION;
            assert_eq!(
                bs58::encode(&data[..]).onto(&mut expected[..]).unwrap(),
                DIGITS
            );
            assert!(to_base58(&data, &mut text));
            assert!(text == expected);
            assert!(matches_bytes(&text, &data));
            assert!(!matches_bytes(&text[1..], &data));
            for i in [0, 1, 2, 3, 4, 5, 7, DIGITS / 2, DIGITS - 1] {
                let original = text[i];
                for changed in [b'0', b'1', b'z', 255] {
                    text[i] = changed;
                    assert_eq!(matches_bytes(&text, &data), changed == original);
                }
                text[i] = original;
            }
            for i in [0, 1, MARKER, MARKER + 1, PAYLOAD - 1, BYTES - 1] {
                data[i] ^= 1;
                assert!(!matches_bytes(&text, &data));
                data[i] ^= 1;
            }
        }
    }
}
