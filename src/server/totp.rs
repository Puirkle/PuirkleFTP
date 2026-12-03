//! Two-factor login codes (TOTP, RFC 6238): the 6-digit codes shown by
//! Google Authenticator, Microsoft Authenticator, 2FAS, Authy and similar apps.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::time::{SystemTime, UNIX_EPOCH};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=' && *c != '-') {
        let v = ALPHABET.iter().position(|&a| a as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// A new random secret (160 bits), in base32.
pub fn new_secret() -> String {
    let mut b = [0u8; 20];
    getrandom::getrandom(&mut b).expect("random numbers");
    base32_encode(&b)
}

fn code_at(key: &[u8], step: u64) -> u32 {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let n = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    n % 1_000_000
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The code for this moment (for showing in tests).
#[cfg(test)]
pub fn current_code(secret: &str) -> Option<String> {
    let key = base32_decode(secret)?;
    Some(format!("{:06}", code_at(&key, now() / 30)))
}

/// Check a 6-digit code, allowing the previous and next 30-second step (clock drift).
pub fn verify(secret: &str, code: &str) -> bool {
    verify_at(secret, code, now())
}

fn verify_at(secret: &str, code: &str, unix: u64) -> bool {
    let code = code.trim().replace(' ', "");
    let (Some(key), Ok(n)) = (base32_decode(secret), code.parse::<u32>()) else { return false };
    if code.len() != 6 || key.is_empty() {
        return false;
    }
    let step = unix / 30;
    [step.saturating_sub(1), step, step + 1].iter().any(|&s| code_at(&key, s) == n)
}

/// The link the phone app reads from the QR code.
pub fn otpauth_uri(secret: &str, account: &str, issuer: &str) -> String {
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    format!("otpauth://totp/{}:{}?secret={secret}&issuer={}&digits=6&period=30", enc(issuer), enc(account), enc(issuer))
}

/// FTP has no second prompt, so users type the code right after the password
/// ("mypassword123456"). Splits that into (password, code).
pub fn split_password_code(input: &str) -> Option<(&str, &str)> {
    if input.len() < 6 || !input.is_char_boundary(input.len() - 6) {
        return None;
    }
    let (p, c) = input.split_at(input.len() - 6);
    c.bytes().all(|b| b.is_ascii_digit()).then_some((p, c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 SHA-1 test key "12345678901234567890", 8 digits there; the last 6 here.
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        for (t, code) in [(59u64, "287082"), (1_111_111_109, "081804"), (1_234_567_890, "005924"), (2_000_000_000, "279037")] {
            assert!(verify_at(&secret, code, t), "{t}");
        }
        assert!(verify_at(&secret, "287082", 59 + 30), "previous step still accepted");
        assert!(!verify_at(&secret, "287082", 59 + 90), "too old");
        assert!(!verify_at(&secret, "12345", 59));
    }

    #[test]
    fn base32_round_trip_and_split() {
        let s = new_secret();
        assert_eq!(s.len(), 32);
        assert_eq!(base32_encode(&base32_decode(&s).unwrap()), s);
        assert_eq!(base32_decode("gezd gnbv"), base32_decode("GEZDGNBV"));
        assert_eq!(split_password_code("secret123456"), Some(("secret", "123456")));
        assert_eq!(split_password_code("short"), None);
        assert_eq!(split_password_code("pass12345x"), None);
        assert!(otpauth_uri("ABC", "bob", "PuirkleFTP Server").starts_with("otpauth://totp/PuirkleFTP%20Server:bob?secret=ABC"));
    }
}
