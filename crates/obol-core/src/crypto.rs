use crate::error::{ObolError, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::password_hash::rand_core::{OsRng, RngCore};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use std::sync::RwLock;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct DbAesKey([u8; 32]);

/// Holds runtime cryptographic keys exclusively in process memory with zeroization on drop.
pub struct Keyring {
    db_key: RwLock<Option<DbAesKey>>,
    hmac_key: [u8; 32],
    image_hmac_key: [u8; 32],
    session_secret: [u8; 32],
}

impl Drop for Keyring {
    fn drop(&mut self) {
        self.hmac_key.zeroize();
        self.image_hmac_key.zeroize();
        self.session_secret.zeroize();
    }
}

impl Keyring {
    pub fn new(hmac_secret: &str, image_secret: &str, session_secret: &str) -> Self {
        Self {
            db_key: RwLock::new(None),
            hmac_key: derive_32(b"obol:blind-hmac:v1", hmac_secret.as_bytes()),
            image_hmac_key: derive_32(b"obol:image-proxy:v1", image_secret.as_bytes()),
            session_secret: derive_32(b"obol:session:v1", session_secret.as_bytes()),
        }
    }

    /// Derive and store the 256-bit DB_KEY in RAM only (never persisted to disk).
    pub fn unlock_db_key(&self, passphrase: &str) -> Result<String> {
        if passphrase.trim().len() < 12 {
            return Err(ObolError::Validation(
                "DB_KEY passphrase must be at least 12 characters".into(),
            ));
        }
        let derived = derive_32(b"obol:db-aes-gcm:v1", passphrase.as_bytes());
        let mut fp_hasher = Sha256::new();
        fp_hasher.update(&derived);
        let fp = hex::encode(&fp_hasher.finalize()[..4]);

        let mut guard = self
            .db_key
            .write()
            .map_err(|_| ObolError::Crypto("db_key lock poisoned".into()))?;
        *guard = Some(DbAesKey(derived));
        Ok(format!("0x{fp}"))
    }

    pub fn lock_db_key(&self) -> Result<()> {
        let mut guard = self
            .db_key
            .write()
            .map_err(|_| ObolError::Crypto("db_key lock poisoned".into()))?;
        *guard = None;
        Ok(())
    }

    pub fn is_db_unlocked(&self) -> bool {
        self.db_key.read().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Encrypt sensitive PII/message bytes with AES-256-GCM + domain AAD.
    /// Layout: [12-byte nonce || ciphertext || 16-byte GCM tag].
    pub fn db_encrypt(&self, aad: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let guard = self
            .db_key
            .read()
            .map_err(|_| ObolError::Crypto("db_key lock poisoned".into()))?;
        let key = guard.as_ref().ok_or(ObolError::DbKeyLocked)?;
        let cipher = Aes256Gcm::new_from_slice(&key.0)
            .map_err(|e| ObolError::Crypto(e.to_string()))?;

        let nonce_bytes = random_bytes(12);
        let nonce = Nonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| ObolError::Crypto("invalid nonce length".into()))?;
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| ObolError::Crypto(e.to_string()))?;

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn db_decrypt(&self, aad: &str, blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < 12 + 16 {
            return Err(ObolError::Crypto("ciphertext truncated".into()));
        }
        let guard = self
            .db_key
            .read()
            .map_err(|_| ObolError::Crypto("db_key lock poisoned".into()))?;
        let key = guard.as_ref().ok_or(ObolError::DbKeyLocked)?;
        let cipher = Aes256Gcm::new_from_slice(&key.0)
            .map_err(|e| ObolError::Crypto(e.to_string()))?;

        let nonce = Nonce::try_from(&blob[..12])
            .map_err(|_| ObolError::Crypto("invalid nonce length".into()))?;
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &blob[12..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| ObolError::Crypto("decryption or AAD verification failed".into()))
    }

    /// Keyed blind HMAC-SHA256 index for O(1) lookup of encrypted emails, IPs, or passkeys.
    pub fn blind_hmac(&self, namespace: &str, canonical_value: &str) -> Vec<u8> {
        let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(&self.hmac_key)
            .expect("HMAC key is always 32 bytes");
        mac.update(namespace.as_bytes());
        mac.update(b":");
        mac.update(canonical_value.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    /// Sign image proxy requests binding ALL parameters (bucket, width, height, URL)
    /// so attackers cannot tamper with resize dimensions without invalidating the MAC.
    pub fn sign_image_proxy(&self, bucket: &str, width: u16, height: u16, url: &str) -> String {
        let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(&self.image_hmac_key)
            .expect("HMAC key is always 32 bytes");
        mac.update(format!("{bucket}:{width}x{height}:{url}").as_bytes());
        let tag = mac.finalize().into_bytes();
        URL_SAFE_NO_PAD.encode(&tag[..16])
    }

    pub fn verify_image_proxy(
        &self,
        bucket: &str,
        width: u16,
        height: u16,
        url: &str,
        sig: &str,
    ) -> bool {
        let expected = self.sign_image_proxy(bucket, width, height, url);
        constant_time_eq_str(&expected, sig)
    }

    /// Compute per-session CSRF token from session's CSRF secret and user ID.
    pub fn csrf_token(&self, session_csrf_secret: &[u8], user_id: i64) -> String {
        let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(&self.session_secret)
            .expect("HMAC key is always 32 bytes");
        mac.update(b"csrf:");
        mac.update(&user_id.to_be_bytes());
        mac.update(b":");
        mac.update(session_csrf_secret);
        URL_SAFE_NO_PAD.encode(&mac.finalize().into_bytes()[..24])
    }

    pub fn verify_csrf_token(&self, session_csrf_secret: &[u8], user_id: i64, provided: &str) -> bool {
        let expected = self.csrf_token(session_csrf_secret, user_id);
        constant_time_eq_str(&expected, provided)
    }
}

pub fn sha256_bytes(input: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(input);
    h.finalize().to_vec()
}

pub fn random_token_hex(num_bytes: usize) -> String {
    hex::encode(random_bytes(num_bytes))
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let chunk = OsRng.next_u64().to_ne_bytes();
        let take = (len - out.len()).min(chunk.len());
        out.extend_from_slice(&chunk[..take]);
    }
    out
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn derive_32(domain: &[u8], secret: &[u8]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(domain);
    h.update(b":");
    h.update(secret);
    let digest = h.finalize();
    digest[..32].try_into().expect("SHA-512 digest is 64 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn db_encrypt_requires_unlock_and_enforces_aad() {
        let kr = Keyring::new("hmac", "img", "sess");
        assert!(matches!(
            kr.db_encrypt("users.email:1", b"a@b.test"),
            Err(ObolError::DbKeyLocked)
        ));

        let fp = kr.unlock_db_key("correct-horse-battery-staple").unwrap();
        assert!(fp.starts_with("0x"));
        assert!(kr.is_db_unlocked());

        let ct = kr.db_encrypt("users.email:1", b"alice@example.org").unwrap();
        let pt = kr.db_decrypt("users.email:1", &ct).unwrap();
        assert_eq!(pt, b"alice@example.org");

        // Swapping AAD (e.g. row migration/swap attack) must fail authentication
        assert!(kr.db_decrypt("users.email:2", &ct).is_err());

        kr.lock_db_key().unwrap();
        assert!(!kr.is_db_unlocked());
    }

    #[test]
    fn image_proxy_mac_binds_dimensions() {
        let kr = Keyring::new("hmac", "img", "sess");
        let sig = kr.sign_image_proxy("cover", 300, 300, "https://img.example/a.png");
        assert!(kr.verify_image_proxy("cover", 300, 300, "https://img.example/a.png", &sig));
        // Tampering with width/height must fail because dimensions are bound inside the MAC.
        assert!(!kr.verify_image_proxy("cover", 9999, 9999, "https://img.example/a.png", &sig));
    }

    #[test]
    fn blind_hmac_is_deterministic_and_scoped() {
        let kr = Keyring::new("hmac", "img", "sess");
        let a = kr.blind_hmac("email", "alice@example.org");
        let b = kr.blind_hmac("email", "alice@example.org");
        let c = kr.blind_hmac("ip", "alice@example.org");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
