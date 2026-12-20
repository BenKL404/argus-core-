//! The Argus vault key model.
//!
//! Every account has a random 256-bit data encryption key (the DEK). Every
//! secret Argus stores is encrypted under it with AES-256-GCM. The DEK itself
//! only ever reaches disk or the sync server *wrapped*: encrypted under a key
//! derived from the master password, and a second time under a key derived
//! from a one-time recovery key. Changing the password re-wraps the DEK, so no
//! stored data is ever re-encrypted, and the server, which only holds the
//! wrapped forms, cannot recover the DEK without one of the two secrets.
//!
//! This crate is pure: it holds no global state and does no I/O. The
//! application keeps the unwrapped DEK in memory (zeroized on lock) and decides
//! where the key material is stored. See `PROTOCOL.md` for the formats.
//!
//! ## Key derivation
//!
//! New key material is wrapped with **Argon2id**, whose cost parameters travel
//! in the blob so they can be raised later without invalidating existing
//! files. Because the blob may come from the server, those parameters are
//! bounded before use (see [`ARGON2_MAX_M_COST`]). Material written by builds
//! before the Argon2id switch used **scrypt** and carries no `kdf` field; it is
//! still readable, and [`unlock`] hands back re-wrapped material.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

/// A 256-bit key, wiped from memory when dropped.
pub type Key = Zeroizing<[u8; 32]>;

/// Argon2id cost for new material: 19 MiB, 2 passes, 1 lane, the OWASP
/// minimum for interactive use.
pub const ARGON2_M_COST: u32 = 19 * 1024;
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;

/// Upper bounds on the Argon2id cost read from a blob. Material can come from
/// the sync server; without a bound, a hostile server could make the client
/// allocate or compute without limit. Material outside these bounds is
/// rejected as unreadable.
pub const ARGON2_MAX_M_COST: u32 = 1024 * 1024; // 1 GiB, in KiB
pub const ARGON2_MAX_T_COST: u32 = 16;
pub const ARGON2_MAX_P_COST: u32 = 16;

/// scrypt cost used by builds before the Argon2id switch (N = 2^15, r = 8, p = 1).
const SCRYPT_LOG_N: u8 = 15;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;

/// Version written in new key material. `2` makes a build that predates
/// Argon2id reject it outright instead of reading it with scrypt.
pub const MATERIAL_VERSION: u32 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The key material JSON could not be parsed.
    Format(String),
    /// A primitive failed (should not happen with valid inputs).
    Crypto(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Format(e) => write!(f, "vault: key material: {e}"),
            Error::Crypto(e) => write!(f, "vault: {e}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

// ── Stored shapes ─────────────────────────────────────────────────────────────

/// One wrapping of the DEK. All byte fields are standard base64.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WrappedKey {
    /// `"argon2id"`, or absent on material written before the migration (scrypt).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<String>,
    /// Argon2id memory cost in KiB, passes and lanes; present with `kdf`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub m: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p: Option<u32>,
    /// 16-byte KDF salt.
    pub salt: String,
    /// 12-byte AES-GCM nonce.
    pub iv: String,
    /// 16-byte AES-GCM tag.
    pub tag: String,
    /// The 32-byte DEK, encrypted.
    pub ct: String,
}

impl WrappedKey {
    /// True when this blob predates the Argon2id migration.
    pub fn is_legacy(&self) -> bool {
        !matches!(self.kdf.as_deref(), Some("argon2id"))
    }
}

/// The DEK wrapped twice: under the master password (`pw`) and under the
/// recovery key (`rk`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct KeyMaterial {
    pub v: u32,
    pub pw: WrappedKey,
    pub rk: WrappedKey,
}

impl KeyMaterial {
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json).map_err(|e| Error::Format(e.to_string()))
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|e| Error::Format(e.to_string()))
    }
}

// ── Primitives ────────────────────────────────────────────────────────────────

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

/// A fresh random DEK.
pub fn new_dek() -> Key {
    let mut k = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(k.as_mut());
    k
}

/// AES-256-GCM with a random 96-bit nonce and no associated data. Returns
/// `(nonce, tag, ciphertext)`: the tag is kept apart so the stored shape
/// matches what the first (Node `crypto`) implementation wrote.
fn seal(key: &[u8; 32], plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let iv = random_bytes(12);
    let cipher = Aes256Gcm::new(key.into());
    let mut out = cipher
        .encrypt(Nonce::from_slice(&iv), Payload { msg: plain, aad: &[] })
        .map_err(|_| Error::Crypto("encryption failed"))?;
    let tag = out.split_off(out.len() - 16);
    Ok((iv, tag, out))
}

fn unseal(key: &[u8; 32], iv: &[u8], tag: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    if iv.len() != 12 || tag.len() != 16 {
        return None;
    }
    let cipher = Aes256Gcm::new(key.into());
    let mut joined = Vec::with_capacity(ct.len() + tag.len());
    joined.extend_from_slice(ct);
    joined.extend_from_slice(tag);
    cipher.decrypt(Nonce::from_slice(iv), Payload { msg: &joined, aad: &[] }).ok()
}

/// NFKC, so a password typed with different but equivalent code points still
/// derives the same key.
fn normalize(secret: &str) -> Zeroizing<String> {
    Zeroizing::new(secret.nfkc().collect::<String>())
}

/// The Argon2id cost recorded in a blob, if it is within bounds.
fn argon2_cost(w: Option<&WrappedKey>) -> Option<(u32, u32, u32)> {
    let (m, t, p) = match w {
        Some(w) => (
            w.m.unwrap_or(ARGON2_M_COST),
            w.t.unwrap_or(ARGON2_T_COST),
            w.p.unwrap_or(ARGON2_P_COST),
        ),
        None => (ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST),
    };
    let ok = (1..=ARGON2_MAX_T_COST).contains(&t)
        && (1..=ARGON2_MAX_P_COST).contains(&p)
        && m >= 8 * p
        && m <= ARGON2_MAX_M_COST;
    ok.then_some((m, t, p))
}

/// Derive a 32-byte wrapping key. `None` when the blob's parameters are out of
/// bounds. CPU-bound by design: callers should run it off the UI thread.
fn derive(secret: &str, salt: &[u8], w: Option<&WrappedKey>) -> Option<Key> {
    let secret = normalize(secret);
    let mut out = Zeroizing::new([0u8; 32]);
    if w.map(|w| w.is_legacy()).unwrap_or(false) {
        let params = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, 32).ok()?;
        scrypt::scrypt(secret.as_bytes(), salt, &params, out.as_mut()).ok()?;
    } else {
        let (m, t, p) = argon2_cost(w)?;
        let params = argon2::Params::new(m, t, p, Some(32)).ok()?;
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(secret.as_bytes(), salt, out.as_mut())
            .ok()?;
    }
    Some(out)
}

/// Wrap `key` under `secret` with Argon2id and a fresh salt.
pub fn wrap(secret: &str, key: &[u8; 32]) -> Result<WrappedKey> {
    let salt = random_bytes(16);
    let derived = derive(secret, &salt, None).ok_or(Error::Crypto("argon2 failed"))?;
    let (iv, tag, ct) = seal(&derived, key)?;
    Ok(WrappedKey {
        kdf: Some("argon2id".to_string()),
        m: Some(ARGON2_M_COST),
        t: Some(ARGON2_T_COST),
        p: Some(ARGON2_P_COST),
        salt: B64.encode(salt),
        iv: B64.encode(iv),
        tag: B64.encode(tag),
        ct: B64.encode(ct),
    })
}

/// Unwrap with whichever KDF the blob records. `None` means the secret is
/// wrong, or the blob is corrupt or out of bounds.
pub fn unwrap_key(secret: &str, w: &WrappedKey) -> Option<Key> {
    let salt = B64.decode(&w.salt).ok()?;
    let iv = B64.decode(&w.iv).ok()?;
    let tag = B64.decode(&w.tag).ok()?;
    let ct = B64.decode(&w.ct).ok()?;
    let derived = derive(secret, &salt, Some(w))?;
    let mut plain = unseal(&derived, &iv, &tag, &ct)?;
    if plain.len() != 32 {
        plain.zeroize();
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plain);
    plain.zeroize();
    Some(key)
}

// ── Recovery key ──────────────────────────────────────────────────────────────

const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// 32 characters from a 32-symbol alphabet (160 bits), in 8 groups of 4.
/// 256 is a multiple of 32, so taking a random byte modulo 32 is unbiased.
pub fn new_recovery_key() -> String {
    let bytes = Zeroizing::new(random_bytes(32));
    let chars: Zeroizing<String> = Zeroizing::new(
        bytes.iter().map(|b| RECOVERY_ALPHABET[(*b as usize) % RECOVERY_ALPHABET.len()] as char).collect(),
    );
    chars
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}

/// The form a recovery key is derived from: ASCII letters and digits only,
/// upper case, so dashes, spaces and case don't matter when it is typed back.
pub fn normalize_recovery_key(k: &str) -> Zeroizing<String> {
    Zeroizing::new(k.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect())
}

// ── Operations ────────────────────────────────────────────────────────────────

/// Key material for `dek`, wrapped under `password` and `recovery_key`.
pub fn setup(password: &str, recovery_key: &str, dek: &[u8; 32]) -> Result<KeyMaterial> {
    Ok(KeyMaterial {
        v: MATERIAL_VERSION,
        pw: wrap(password, dek)?,
        rk: wrap(&normalize_recovery_key(recovery_key), dek)?,
    })
}

/// Result of a successful [`unlock`].
pub struct Unlocked {
    pub dek: Key,
    /// Set when the material predated Argon2id: the `pw` slot re-wrapped with
    /// Argon2id. The caller stores it in place of the old material. The `rk`
    /// slot can only be re-wrapped during [`recover`], so it is kept as is.
    pub migrated: Option<KeyMaterial>,
}

/// Unwrap the DEK with the master password. `Ok(None)` when the password is wrong.
pub fn unlock(password: &str, m: &KeyMaterial) -> Result<Option<Unlocked>> {
    let Some(dek) = unwrap_key(password, &m.pw) else {
        return Ok(None);
    };
    let migrated = if m.pw.is_legacy() || m.rk.is_legacy() {
        Some(KeyMaterial { v: MATERIAL_VERSION, pw: wrap(password, &dek)?, rk: m.rk.clone() })
    } else {
        None
    };
    Ok(Some(Unlocked { dek, migrated }))
}

/// Unwrap with the recovery key and re-wrap both slots, under `new_password`
/// and the same recovery key. `Ok(None)` when the recovery key is wrong.
pub fn recover(recovery_key: &str, new_password: &str, m: &KeyMaterial) -> Result<Option<(Key, KeyMaterial)>> {
    let normalized = normalize_recovery_key(recovery_key);
    let Some(dek) = unwrap_key(&normalized, &m.rk) else {
        return Ok(None);
    };
    let next = KeyMaterial { v: MATERIAL_VERSION, pw: wrap(new_password, &dek)?, rk: wrap(&normalized, &dek)? };
    Ok(Some((dek, next)))
}

/// Re-wrap the DEK under a new password. `Ok(None)` when the old one is wrong.
pub fn change_password(old_password: &str, new_password: &str, m: &KeyMaterial) -> Result<Option<KeyMaterial>> {
    let Some(dek) = unwrap_key(old_password, &m.pw) else {
        return Ok(None);
    };
    Ok(Some(KeyMaterial { v: MATERIAL_VERSION, pw: wrap(new_password, &dek)?, rk: m.rk.clone() }))
}

// ── Data encryption ───────────────────────────────────────────────────────────

/// Encrypt a secret under the DEK: `base64(nonce ‖ tag ‖ ciphertext)`.
pub fn encrypt(dek: &[u8; 32], plaintext: &str) -> Result<String> {
    let (iv, tag, ct) = seal(dek, plaintext.as_bytes())?;
    let mut joined = Vec::with_capacity(iv.len() + tag.len() + ct.len());
    joined.extend_from_slice(&iv);
    joined.extend_from_slice(&tag);
    joined.extend_from_slice(&ct);
    Ok(B64.encode(joined))
}

/// Decrypt what [`encrypt`] produced. `None` when it can't be read with this key.
pub fn decrypt(dek: &[u8; 32], ciphertext: &str) -> Option<String> {
    let buf = B64.decode(ciphertext).ok()?;
    if buf.len() < 28 {
        return None;
    }
    let mut plain = unseal(dek, &buf[..12], &buf[12..28], &buf[28..])?;
    let text = String::from_utf8(plain.clone()).ok();
    plain.zeroize();
    text
}

// ── Legacy data ───────────────────────────────────────────────────────────────

/// Builds before 2026 encrypted a guest's (local-only) data under this fixed
/// key, which gave no protection beyond the operating system's own. It is kept
/// only to move such data under a real DEK. See `PROTOCOL.md`, "Known limits".
pub fn legacy_guest_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    let seed = b"lk-vault-local-transparent-key";
    k[..seed.len()].copy_from_slice(seed);
    k
}

/// Re-encrypt blocks written by older builds under `dek`. `legacy_key` is the
/// key they were written with (a server-derived key in early account builds),
/// or `None` for the fixed guest key. Blocks already readable with `dek` come
/// back unchanged; unreadable ones as `None`.
pub fn reencrypt_legacy(dek: &[u8; 32], items: &[String], legacy_key: Option<&[u8; 32]>) -> Vec<Option<String>> {
    let guest = Zeroizing::new(legacy_guest_key());
    let legacy: &[u8; 32] = legacy_key.unwrap_or(&guest);
    items
        .iter()
        .map(|item| {
            if decrypt(dek, item).is_some() {
                return Some(item.clone());
            }
            let plain = Zeroizing::new(decrypt(legacy, item)?);
            encrypt(dek, &plain).ok()
        })
        .collect()
}
