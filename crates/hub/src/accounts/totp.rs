//! Time-based one-time codes (RFC 6238, HMAC-SHA1, 6 digits, 30 seconds: what
//! every authenticator app does by default), and the other small pieces
//! two-factor authentication is made of: base32, recovery codes, the QR code.
//! Pure functions: the state lives in `twofactor.rs`.

use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Seconds a code is valid for.
pub const STEP_SECS: u64 = 30;
const DIGITS: u32 = 6;
/// Secret length in bytes: what RFC 4226 recommends (160 bits).
const SECRET_LEN: usize = 20;
/// Steps accepted on each side of the current one, for clock drift.
const WINDOW: i64 = 1;
/// Recovery codes given at once, and the characters of each.
pub const RECOVERY_CODES: usize = 10;
const RECOVERY_CODE_LEN: usize = 16;
/// Name shown in the authenticator app.
const ISSUER: &str = "hinoko";

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn new_secret() -> Vec<u8> {
    let mut secret = vec![0u8; SECRET_LEN];
    rand::rng().fill_bytes(&mut secret);
    secret
}

/// The time step a Unix time falls in.
pub fn step_at(unix_secs: u64) -> i64 {
    i64::try_from(unix_secs / STEP_SECS).unwrap_or(i64::MAX)
}

/// The code of `step` (RFC 4226 dynamic truncation).
pub fn code_at(secret: &[u8], step: i64) -> String {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret).expect("HMAC takes any key size");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let truncated = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!(
        "{:0width$}",
        truncated % 10u32.pow(DIGITS),
        width = DIGITS as usize
    )
}

/// The step `code` is the code of, within the accepted window around `now`
/// (the latest first, so a replay of an older step can never win over it).
pub fn matching_step(secret: &[u8], code: &str, now_unix_secs: u64) -> Option<i64> {
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = step_at(now_unix_secs);
    // Every step is compared, whatever the first outcome: no timing tell.
    let mut found = None;
    for step in (current - WINDOW..=current + WINDOW).rev() {
        if constant_time_eq(code_at(secret, step).as_bytes(), code.as_bytes()) && found.is_none() {
            found = Some(step);
        }
    }
    found
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ------------------------------------------------------------------- base32

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 0x1f) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 0x1f) as usize]));
    }
    out
}

// ---------------------------------------------------------- recovery codes

/// A new recovery code: 80 random bits, in 4 groups of 4 (`ABCD-EFGH-…`).
pub fn new_recovery_code() -> String {
    let mut bytes = [0u8; RECOVERY_CODE_LEN];
    rand::rng().fill_bytes(&mut bytes);
    let chars: Vec<char> = bytes
        .iter()
        .map(|b| char::from(BASE32[usize::from(b & 0x1f)]))
        .collect();
    chars
        .chunks(4)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// A recovery code as typed: case, spaces and hyphens do not matter.
pub fn normalize_recovery_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// What is stored of a recovery code. The codes are random and long, so a
/// fast hash is enough: there is nothing to guess.
pub fn hash_recovery_code(input: &str) -> Vec<u8> {
    Sha256::digest(normalize_recovery_code(input).as_bytes()).to_vec()
}

/// Whether `input` looks like a code of the authenticator app (not a recovery
/// code): digits only, spaces and hyphens ignored.
pub fn totp_input(input: &str) -> Option<String> {
    let digits: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    (digits.len() == DIGITS as usize && digits.bytes().all(|b| b.is_ascii_digit()))
        .then_some(digits)
}

// ------------------------------------------------------------ authenticator

/// The `otpauth://` link authenticator apps read from the QR code.
pub fn otpauth_uri(secret: &[u8], username: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        issuer = ISSUER,
        account = percent_encode(username),
        secret = base32_encode(secret),
    )
}

fn percent_encode(text: &str) -> String {
    use std::fmt::Write;
    text.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

/// The QR code of `uri` as an SVG image: black on white, whatever the theme,
/// so that every camera reads it.
pub fn qr_svg(uri: &str) -> Result<String, qrcode::types::QrError> {
    use qrcode::render::svg;
    Ok(qrcode::QrCode::new(uri.as_bytes())?
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The RFC 6238 test secret ("12345678901234567890"): its SHA-1 codes are
    /// the last 6 digits of the RFC's 8-digit values.
    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn matches_the_rfc_6238_vectors() {
        for (time, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code_at(RFC_SECRET, step_at(time)), code, "at {time}");
        }
    }

    #[test]
    fn accepts_one_step_each_side_only() {
        let now = 1_700_000_015;
        let step = step_at(now);
        for (offset, ok) in [(-2, false), (-1, true), (0, true), (1, true), (2, false)] {
            let code = code_at(RFC_SECRET, step + offset);
            assert_eq!(
                matching_step(RFC_SECRET, &code, now),
                ok.then_some(step + offset),
                "offset {offset}"
            );
        }
    }

    #[test]
    fn refuses_what_is_not_a_code() {
        let now = 1_700_000_015;
        let right = code_at(RFC_SECRET, step_at(now));
        assert!(matching_step(RFC_SECRET, &right, now).is_some());
        assert!(matching_step(RFC_SECRET, &right[..5], now).is_none());
        assert!(matching_step(RFC_SECRET, &format!("{right}0"), now).is_none());
        assert!(matching_step(RFC_SECRET, "abcdef", now).is_none());
        assert!(matching_step(RFC_SECRET, "", now).is_none());
        // Another secret does not match.
        assert!(matching_step(b"another secret....", &right, now).is_none());
    }

    #[test]
    fn encodes_base32() {
        // RFC 4648 vectors, without padding.
        for (bytes, text) in [
            (&b""[..], ""),
            (b"f", "MY"),
            (b"fo", "MZXQ"),
            (b"foo", "MZXW6"),
            (b"foob", "MZXW6YQ"),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32_encode(bytes), text);
        }
    }

    #[test]
    fn recovery_codes_are_random_and_forgiving_to_type() {
        let (a, b) = (new_recovery_code(), new_recovery_code());
        assert_ne!(a, b);
        assert_eq!(a.len(), 19, "{a}");
        assert_eq!(a.matches('-').count(), 3);
        let typed = a.to_lowercase().replace('-', " ");
        assert_eq!(hash_recovery_code(&typed), hash_recovery_code(&a));
        assert_ne!(hash_recovery_code(&a), hash_recovery_code(&b));
    }

    #[test]
    fn tells_a_totp_code_from_a_recovery_code() {
        assert_eq!(totp_input("123456").as_deref(), Some("123456"));
        assert_eq!(totp_input("123 456").as_deref(), Some("123456"));
        assert_eq!(totp_input("12345"), None);
        assert_eq!(totp_input(&new_recovery_code()), None);
    }

    #[test]
    fn builds_the_authenticator_link() {
        let uri = otpauth_uri(RFC_SECRET, "jean dupont@x");
        assert!(uri.starts_with(
            "otpauth://totp/hinoko:jean%20dupont%40x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&"
        ));
        assert!(uri.contains("issuer=hinoko") && uri.ends_with("period=30"));
        assert!(qr_svg(&uri).unwrap().starts_with("<?xml"));
    }
}
