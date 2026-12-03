//! Saved passwords are encrypted with Windows' DPAPI for the current Windows user, so the
//! settings files don't hold them as plain text and another account can't read them.
//! Stored as "dpapi:<base64>"; older plain-text values are still read (and encrypted on
//! the next save). Use with `#[serde(with = "crate::secret")]`.

use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serializer};

const PREFIX: &str = "dpapi:";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

pub fn serialize<S: Serializer>(value: &str, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&protect(value))
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let raw = String::deserialize(d)?;
    Ok(unprotect(&raw))
}

/// Encrypt for storage (empty stays empty; if Windows refuses, nothing is stored).
pub fn protect(plain: &str) -> String {
    if plain.is_empty() {
        return String::new();
    }
    match dpapi::encrypt(plain.as_bytes()) {
        Some(bytes) => format!("{PREFIX}{}", B64.encode(bytes)),
        None => String::new(),
    }
}

/// Decrypt a stored value. Plain text from older versions is returned as is; a value that
/// can't be decrypted (another Windows user or PC) gives an empty password.
pub fn unprotect(stored: &str) -> String {
    let Some(b64) = stored.strip_prefix(PREFIX) else { return stored.to_string() };
    B64.decode(b64)
        .ok()
        .and_then(|b| dpapi::decrypt(&b))
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

#[cfg(windows)]
mod dpapi {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const ENTROPY: &[u8] = b"PuirkleFTP saved password";

    fn run(data: &[u8], encrypt: bool) -> Option<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let entropy = CRYPT_INTEGER_BLOB { cbData: ENTROPY.len() as u32, pbData: ENTROPY.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        // SAFETY: the blobs point to live buffers for the duration of the call; the output
        // buffer is allocated by Windows and freed with LocalFree below.
        let ok = unsafe {
            if encrypt {
                CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            } else {
                CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
            }
        };
        if ok == 0 || out.pbData.is_null() {
            return None;
        }
        // SAFETY: Windows returned cbData bytes at pbData.
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe { LocalFree(out.pbData as _) };
        Some(v)
    }

    pub fn encrypt(data: &[u8]) -> Option<Vec<u8>> {
        run(data, true)
    }

    pub fn decrypt(data: &[u8]) -> Option<Vec<u8>> {
        run(data, false)
    }
}

#[cfg(not(windows))]
mod dpapi {
    pub fn encrypt(_: &[u8]) -> Option<Vec<u8>> {
        None
    }
    pub fn decrypt(_: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_old_plain_text() {
        let stored = protect("s3cret pässword");
        assert!(stored.starts_with(PREFIX));
        assert!(!stored.contains("s3cret"));
        assert_eq!(unprotect(&stored), "s3cret pässword");
        assert_eq!(unprotect("plain old"), "plain old");
        assert_eq!(protect(""), "");
        assert_eq!(unprotect("dpapi:not-valid"), "");
    }
}
