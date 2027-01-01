#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

pub mod app;
pub mod assess;
pub mod capability;
pub mod catalog;
pub mod census_conflicts;
pub mod contracts;
pub mod discovery;
pub mod environment;
pub mod inventory;
pub mod language;
pub mod mcp;
pub mod network;
pub mod setup;
pub mod storage;
pub mod value_shapes;

/// SHA-256 encoded as 64 lowercase hexadecimal digits for persisted fingerprints.
pub fn sha256_hex(input: &[u8]) -> String {
    encode_hex(&Sha256::digest(input))
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn encode_hex(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for &byte in raw {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode pairs in one pass. Values above 15 mark non-hex bytes.
pub(crate) fn decode_hex(encoded: &str) -> Option<Vec<u8>> {
    const DIGIT: [u8; 256] = {
        let mut table = [u8::MAX; 256];
        let mut i = 0;
        while i < HEX_DIGITS.len() {
            let digit = HEX_DIGITS[i];
            table[digit as usize] = i as u8;
            table[digit.to_ascii_uppercase() as usize] = i as u8;
            i += 1;
        }
        table
    };
    let (pairs, tail) = encoded.as_bytes().as_chunks::<2>();
    if !tail.is_empty() {
        return None;
    }
    let mut bytes = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        let (hi, lo) = (DIGIT[hi as usize], DIGIT[lo as usize]);
        if (hi | lo) > 15 {
            return None;
        }
        bytes.push(hi << 4 | lo);
    }
    Some(bytes)
}

#[cfg(test)]
mod schemas;

#[cfg(test)]
mod tests {
    use super::sha256_hex;

    #[test]
    fn sha256_hex_preserves_known_digests_and_leading_zeros() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"286"),
            "00328ce57bbc14b33bd6695bc8eb32cdf2fb5f3a7d89ec14a42825e15d39df60"
        );
        assert_eq!(
            sha256_hex(&[0, 1, 15, 16, 255]),
            "6dc275912e5ad714d968f2c8ab33c9035eb0d2c59e4b60525df3c2bbab878334"
        );
    }
}
