use crate::crypto::{constant_time_eq_str, sha256_bytes};
use crate::error::{ObolError, Result};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm as TotpAlgo, Secret, TOTP};

pub fn hash_password(plaintext: &str, pepper: &str) -> Result<String> {
    if plaintext.len() < 10 {
        return Err(ObolError::Validation(
            "password must be at least 10 characters".into(),
        ));
    }
    if plaintext.len() > 4096 {
        return Err(ObolError::Validation("password exceeds 4096 bytes".into()));
    }
    // Pre-hash with SHA-256 + pepper so Argon2id handles arbitrary password lengths cleanly
    let pre = prehash_password(plaintext, pepper);
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(19_456, 2, 1, None).map_err(|e| ObolError::Crypto(e.to_string()))?,
    );
    argon2
        .hash_password(&pre, &salt)
        .map(|h| h.to_string())
        .map_err(|e| ObolError::Crypto(e.to_string()))
}

pub fn verify_password(plaintext: &str, pepper: &str, stored_hash: &str) -> bool {
    let pre = prehash_password(plaintext, pepper);
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default().verify_password(&pre, &parsed).is_ok()
}

fn prehash_password(plaintext: &str, pepper: &str) -> Vec<u8> {
    let mut material = Vec::with_capacity(plaintext.len() + pepper.len() + 1);
    material.extend_from_slice(plaintext.as_bytes());
    material.push(0x1f);
    material.extend_from_slice(pepper.as_bytes());
    sha256_bytes(&material)
}

pub fn generate_totp_secret() -> String {
    Secret::generate_secret().to_encoded().to_string()
}

pub fn verify_totp_code(secret_base32: &str, code: &str, account: &str) -> bool {
    let Ok(secret) = Secret::Encoded(secret_base32.to_string()).to_bytes() else {
        return false;
    };
    let Ok(totp) = TOTP::new(TotpAlgo::SHA1, 6, 1, 30, secret, Some("Obol".into()), account.to_string())
    else {
        return false;
    };
    totp.check_current(code.trim()).unwrap_or(false)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LoginWatchState {
    pub attempt_count: u32,
    pub block_count: u32,
    pub blocked_until: Option<DateTime<Utc>>,
}

impl LoginWatchState {
    pub fn is_blocked(&self, now: DateTime<Utc>) -> bool {
        self.blocked_until.map(|until| until > now).unwrap_or(false)
    }

    pub fn record_failure(&mut self, now: DateTime<Utc>) -> LoginWatchOutcome {
        self.attempt_count += 1;
        if self.attempt_count >= 10 {
            self.attempt_count = 0; // Reset attempt_count so block_count escalation works!
            self.block_count += 1;
            if self.block_count >= 4 {
                self.blocked_until = Some(now + Duration::hours(24));
                return LoginWatchOutcome::AutoBanIp;
            }
            self.blocked_until = Some(now + Duration::minutes(15 * i64::from(self.block_count)));
            return LoginWatchOutcome::LockedOut;
        }
        LoginWatchOutcome::AttemptRecorded
    }

    pub fn clear_on_success(&mut self) {
        self.attempt_count = 0;
        self.block_count = 0;
        self.blocked_until = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginWatchOutcome {
    AttemptRecorded,
    LockedOut,
    AutoBanIp,
}

#[derive(Debug, Clone)]
pub struct MfaCheckInput<'a> {
    pub totp_secret_base32: Option<&'a str>,
    pub recovery_hashes: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginDecision {
    Success {
        consumed_recovery_index: Option<usize>,
        requires_asn_challenge: bool,
    },
}

/// Authoritative login sequence enforcing strict ordering invariants:
/// 1. Server-side lockout check BEFORE credential check.
/// 2. Password verified BEFORE MFA / single-use recovery code consumption!
/// 3. Enabled / lock check before MFA/session creation.
/// 4. Optional ASN familiarity verification.
pub fn evaluate_login(
    now: DateTime<Utc>,
    watch: &LoginWatchState,
    ip_banned: bool,
    password: &str,
    pepper: &str,
    stored_password_hash: &str,
    account_enabled: bool,
    account_locked: bool,
    username: &str,
    mfa_input: MfaCheckInput<'_>,
    submitted_mfa: Option<&str>,
    asn_known: bool,
    enforce_asn_check: bool,
) -> Result<LoginDecision> {
    if ip_banned {
        return Err(ObolError::Forbidden("IP address is banned".into()));
    }
    if watch.is_blocked(now) {
        return Err(ObolError::RateLocked(
            watch.blocked_until.unwrap().to_rfc3339(),
        ));
    }

    // Password MUST be validated BEFORE any MFA or recovery token check.
    if !verify_password(password, pepper, stored_password_hash) {
        return Err(ObolError::Auth("invalid credentials".into()));
    }
    if !account_enabled {
        return Err(ObolError::Forbidden("account is disabled".into()));
    }
    if account_locked {
        return Err(ObolError::Forbidden("account is locked".into()));
    }

    let mut consumed_recovery_index = None;
    if let Some(secret) = mfa_input.totp_secret_base32 {
        let code = submitted_mfa
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ObolError::Auth("MFA code required".into()))?;

        if !verify_totp_code(secret, code, username) {
            let code_hash = hex::encode(sha256_bytes(code.as_bytes()));
            let idx = mfa_input
                .recovery_hashes
                .iter()
                .position(|h| constant_time_eq_str(h, &code_hash));
            match idx {
                Some(i) => consumed_recovery_index = Some(i),
                None => return Err(ObolError::Auth("invalid MFA or recovery code".into())),
            }
        }
    }

    Ok(LoginDecision::Success {
        consumed_recovery_index,
        requires_asn_challenge: enforce_asn_check && !asn_known,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_password_cannot_burn_recovery_code() {
        let now = Utc::now();
        let pepper = crate::crypto::random_token_hex(16);
        let good_pw = crate::crypto::random_token_hex(16);
        let bad_pw = crate::crypto::random_token_hex(16);
        let pw_hash = hash_password(&good_pw, &pepper).unwrap();
        let rec_code = "RECOVERY-1234-ABCD";
        let rec_hash = hex::encode(sha256_bytes(rec_code.as_bytes()));
        let watch = LoginWatchState::default();

        // Attacker passes valid recovery code with WRONG password
        let res = evaluate_login(
            now,
            &watch,
            false,
            &bad_pw,
            &pepper,
            &pw_hash,
            true,
            false,
            "alice",
            MfaCheckInput {
                totp_secret_base32: Some("JBSWY3DPEHPK3PXP"),
                recovery_hashes: &[rec_hash.clone()],
            },
            Some(rec_code),
            true,
            false,
        );
        assert!(matches!(res, Err(ObolError::Auth(_))));

        // Legitimate user succeeds with RIGHT password and recovery code is still unburned
        let ok = evaluate_login(
            now,
            &watch,
            false,
            &good_pw,
            &pepper,
            &pw_hash,
            true,
            false,
            "alice",
            MfaCheckInput {
                totp_secret_base32: Some("JBSWY3DPEHPK3PXP"),
                recovery_hashes: &[rec_hash],
            },
            Some(rec_code),
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            ok,
            LoginDecision::Success {
                consumed_recovery_index: Some(0),
                requires_asn_challenge: true,
            }
        );
    }

    #[test]
    fn login_watch_enforces_lockout_and_escalates_to_autoban() {
        let now = Utc::now();
        let mut watch = LoginWatchState::default();
        for _ in 0..9 {
            assert_eq!(watch.record_failure(now), LoginWatchOutcome::AttemptRecorded);
        }
        assert_eq!(watch.record_failure(now), LoginWatchOutcome::LockedOut);
        assert!(watch.is_blocked(now));
        assert_eq!(watch.attempt_count, 0);
        assert_eq!(watch.block_count, 1);

        // Escalate across 3 more lockout cycles -> AutoBanIp on 4th block
        for cycle in 2..=4 {
            for _ in 0..9 {
                watch.record_failure(now);
            }
            let out = watch.record_failure(now);
            if cycle < 4 {
                assert_eq!(out, LoginWatchOutcome::LockedOut);
            } else {
                assert_eq!(out, LoginWatchOutcome::AutoBanIp);
            }
        }
    }
}
