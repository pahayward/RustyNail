//! Random tokens, hashing, sealing with the deployment secret, passwords, TOTP.

use anyhow::{Result, anyhow, bail, ensure};
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    hmac,
    rand::{SecureRandom, SystemRandom},
};

pub use rustynail_policy::model::sha256_hex;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).expect("system RNG");
    b
}

/// 256-bit random token, URL-safe.
pub fn random_token() -> String {
    BASE64URL_NOPAD.encode(&random_bytes::<32>())
}

/// Compares two strings in constant time.
pub fn eq_ct(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------------------------------------------------------------- sealing

/// AES-256-GCM with a key derived from the deployment secret.
#[derive(Clone)]
pub struct Sealer {
    key: std::sync::Arc<LessSafeKey>,
}

impl Sealer {
    /// Argon2id over the deployment secret with a per-deployment salt.
    pub fn derive(secret: &str, salt: &[u8]) -> Result<Sealer> {
        let mut k = [0u8; 32];
        Argon2::default()
            .hash_password_into(secret.as_bytes(), salt, &mut k)
            .map_err(|e| anyhow!("deriving key: {e}"))?;
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &k).map_err(|_| anyhow!("bad key"))?);
        Ok(Sealer { key: key.into() })
    }

    /// nonce || ciphertext || tag
    pub fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let nonce = random_bytes::<NONCE_LEN>();
        let mut buf = plain.to_vec();
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf)
            .expect("seal");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        out
    }

    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        ensure!(sealed.len() > NONCE_LEN, "sealed data too short");
        let (n, c) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(n).map_err(|_| anyhow!("bad nonce"))?;
        let mut buf = c.to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map_err(|_| anyhow!("cannot decrypt: wrong deployment secret or corrupted data"))?;
        Ok(plain.to_vec())
    }
}

// ---------------------------------------------------------------- passwords

pub const MIN_PASSWORD_LEN: usize = 12;

pub fn check_password_strength(pw: &str) -> Result<()> {
    ensure!(
        pw.chars().count() >= MIN_PASSWORD_LEN,
        "password must be at least {MIN_PASSWORD_LEN} characters"
    );
    ensure!(pw.chars().count() <= 1024, "password is too long");
    Ok(())
}

pub fn hash_password(pw: &str) -> Result<String> {
    Ok(Argon2::default()
        .hash_password(pw.as_bytes())
        .map_err(|e| anyhow!("hashing password: {e}"))?
        .to_string())
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    Argon2::default().verify_password(pw.as_bytes(), hash).is_ok()
}

/// A hash to verify against when the user does not exist, so timing does not
/// reveal which usernames exist.
pub fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password("not a real password, only for timing").unwrap())
}

// ---------------------------------------------------------------- TOTP (RFC 6238)

pub const TOTP_STEP: u64 = 30;

pub fn new_totp_secret() -> Vec<u8> {
    random_bytes::<20>().to_vec()
}

pub fn totp_secret_b32(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

pub fn totp_uri(secret: &[u8], username: &str) -> String {
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    format!(
        "otpauth://totp/RustyNail:{}?secret={}&issuer=RustyNail&algorithm=SHA1&digits=6&period={TOTP_STEP}",
        enc(username),
        totp_secret_b32(secret)
    )
}

pub fn totp_code(secret: &[u8], step: u64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let h = tag.as_ref();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 1_000_000
}

/// Checks a code against the current step ±1. Returns the matching step, which
/// must be greater than the last one used (no replay).
pub fn totp_verify(secret: &[u8], code: &str, now_unix: u64, last_step: u64) -> Option<u64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let now = now_unix / TOTP_STEP;
    for step in [now.saturating_sub(1), now, now + 1] {
        if step > last_step && totp_code(secret, step) == want {
            return Some(step);
        }
    }
    None
}

// ---------------------------------------------------------------- join tokens

/// `rn1.<secret>.<CA fingerprint>`; returns (secret, fingerprint).
pub fn parse_join_token(token: &str) -> Result<(String, String)> {
    let mut it = token.trim().split('.');
    let (Some(p), Some(s), Some(f), None) = (it.next(), it.next(), it.next(), it.next()) else {
        bail!("malformed join token");
    };
    ensure!(p == rustynail_proto::TOKEN_PREFIX, "unknown join token version");
    ensure!(
        f.len() == 64 && f.bytes().all(|b| b.is_ascii_hexdigit()),
        "malformed join token"
    );
    Ok((s.to_string(), f.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_rfc6238_vector() {
        // RFC 6238 appendix B, SHA1, T = 59 s -> 94287082 (8 digits) -> 287082 (6 digits).
        let secret = b"12345678901234567890";
        assert_eq!(totp_code(secret, 59 / 30), 287082);
        assert_eq!(totp_verify(secret, "287082", 59, 0), Some(1));
        assert_eq!(totp_verify(secret, "287082", 59, 1), None, "replay refused");
    }

    #[test]
    fn seal_round_trip() {
        let s = Sealer::derive("a deployment secret", b"0123456789abcdef").unwrap();
        let sealed = s.seal(b"hello");
        assert_eq!(s.open(&sealed).unwrap(), b"hello");
        let other = Sealer::derive("another secret", b"0123456789abcdef").unwrap();
        assert!(other.open(&sealed).is_err());
    }

    #[test]
    fn passwords() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
    }
}
