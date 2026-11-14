//! Crockford base32, chosen for transcription by hand.
//!
//! The alphabet is `0-9` and `A-Z` without `I`, `L`, `O` and `U`. Decoding is
//! case-insensitive and maps the easily-confused letters to digits: `O` → `0`,
//! `I` and `L` → `1`.

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Decodes one character to its 5-bit value.
pub fn decode_char(c: char) -> Option<u8> {
    let c = c.to_ascii_uppercase();
    let c = match c {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    };
    ALPHABET
        .iter()
        .position(|&a| a as char == c)
        .map(|p| p as u8)
}

/// Encodes bytes whose total bit length is a multiple of 5.
pub fn encode(bytes: &[u8]) -> String {
    assert_eq!(
        bytes.len() * 8 % 5,
        0,
        "length must be a multiple of 5 bits"
    );
    let mut out = String::with_capacity(bytes.len() * 8 / 5);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    out
}

/// Decodes exactly `n` bytes from `s` (which must have `n * 8 / 5`
/// characters, ignoring nothing).
pub fn decode(s: &str, n: usize) -> Option<Vec<u8>> {
    if !(n * 8).is_multiple_of(5) || s.chars().count() != n * 8 / 5 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.chars() {
        acc = (acc << 5) | decode_char(c)? as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Encodes a 20-bit value as 4 characters.
pub fn encode20(v: u32) -> String {
    (0..4)
        .rev()
        .map(|i| ALPHABET[((v >> (5 * i)) & 31) as usize] as char)
        .collect()
}

/// Decodes 4 characters to a 20-bit value.
pub fn decode20(s: &str) -> Option<u32> {
    if s.chars().count() != 4 {
        return None;
    }
    s.chars()
        .try_fold(0u32, |acc, c| Some((acc << 5) | decode_char(c)? as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for n in [0usize, 5, 10, 20] {
            let b: Vec<u8> = (0..n).map(|i| (i * 53 + 7) as u8).collect();
            let s = encode(&b);
            assert_eq!(s.len(), n * 8 / 5);
            assert_eq!(decode(&s, n), Some(b.clone()));
            assert_eq!(decode(&s.to_lowercase(), n), Some(b));
        }
        for v in [0u32, 1, 0xfffff, 0x12345] {
            assert_eq!(decode20(&encode20(v)), Some(v));
        }
    }

    #[test]
    fn confusables() {
        assert_eq!(decode_char('o'), Some(0));
        assert_eq!(decode_char('O'), Some(0));
        assert_eq!(decode_char('i'), Some(1));
        assert_eq!(decode_char('L'), Some(1));
        assert_eq!(decode_char('U'), None);
        assert_eq!(decode_char('-'), None);
        assert!(!encode(&[0xff; 20]).contains(['I', 'L', 'O', 'U']));
    }
}
