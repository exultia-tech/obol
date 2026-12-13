use crate::error::{ObolError, Result};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvMode {
    Dev,
    Test,
    Prod,
}

impl EnvMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dev" | "development" => Ok(Self::Dev),
            "test" | "testing" => Ok(Self::Test),
            "prod" | "production" => Ok(Self::Prod),
            other => Err(ObolError::Config(format!("invalid OBOL_ENV: {other}"))),
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretsConfig {
    pub password_pepper: String,
    pub hmac_key: String,
    pub session_secret: String,
    pub image_hmac_key: String,
    pub admin_unlock_token: String,
}

#[derive(Clone)]
pub struct Config {
    pub env: EnvMode,
    pub bind_addr: String,
    pub database_url: String,
    pub valkey_url: String,
    pub sandbox_url: String,
    pub source_flag: String,
    pub tracker_public_url: String,
    pub image_proxy_enabled: bool,
    pub enforce_asn_check: bool,
    pub request_tax_bps: u16,
    pub secrets: SecretsConfig,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let env = match std::env::var("OBOL_ENV") {
            Ok(v) => EnvMode::parse(&v)?,
            Err(_) => EnvMode::Dev,
        };

        let cfg = Self {
            env,
            bind_addr: std::env::var("OBOL_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into()),
            database_url: std::env::var("OBOL_DATABASE_URL")
                .unwrap_or_else(|_| "postgres://obol:dev_only_change_me@127.0.0.1:5432/obol".into()),
            valkey_url: std::env::var("OBOL_VALKEY_URL")
                .unwrap_or_else(|_| "redis://127.0.0.1:6379".into()),
            sandbox_url: std::env::var("OBOL_SANDBOX_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:9000".into()),
            source_flag: std::env::var("OBOL_SOURCE_FLAG").unwrap_or_else(|_| "OBOL".into()),
            tracker_public_url: std::env::var("OBOL_TRACKER_PUBLIC_URL")
                .unwrap_or_else(|_| "https://localhost/announce".into()),
            image_proxy_enabled: std::env::var("OBOL_IMAGE_PROXY_ENABLED")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(true),
            enforce_asn_check: std::env::var("OBOL_ENFORCE_ASN")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(true),
            request_tax_bps: std::env::var("OBOL_REQUEST_TAX_BPS")
                .ok()
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(0),
            secrets: SecretsConfig {
                password_pepper: std::env::var("OBOL_PASSWORD_PEPPER")
                    .unwrap_or_else(|_| "dev_pepper_change_in_prod_32bytes".into()),
                hmac_key: std::env::var("OBOL_HMAC_KEY")
                    .unwrap_or_else(|_| "dev_hmac_key_change_in_prod_32byte".into()),
                session_secret: std::env::var("OBOL_SESSION_SECRET")
                    .unwrap_or_else(|_| "dev_session_secret_change_in_prod".into()),
                image_hmac_key: std::env::var("OBOL_IMAGE_HMAC_KEY")
                    .unwrap_or_else(|_| "dev_image_hmac_change_in_prod_32".into()),
                admin_unlock_token: std::env::var("OBOL_ADMIN_UNLOCK_TOKEN")
                    .unwrap_or_else(|_| "dev_admin_unlock_token_change_me".into()),
            },
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn for_testing() -> Self {
        Self {
            env: EnvMode::Test,
            bind_addr: "127.0.0.1:0".into(),
            database_url: "postgres://obol:test@127.0.0.1:5432/obol_test".into(),
            valkey_url: "redis://127.0.0.1:6379".into(),
            sandbox_url: "http://127.0.0.1:9000".into(),
            source_flag: "OBOLTEST".into(),
            tracker_public_url: "https://tracker.obol.test/announce".into(),
            image_proxy_enabled: true,
            enforce_asn_check: true,
            request_tax_bps: 1000,
            secrets: SecretsConfig {
                password_pepper: "test_pepper_at_least_32_bytes_long!!".into(),
                hmac_key: "test_hmac_key_at_least_32_bytes_long".into(),
                session_secret: "test_session_secret_32_bytes_long!!".into(),
                image_hmac_key: "test_image_hmac_32_bytes_long_key!!".into(),
                admin_unlock_token: "test_admin_unlock_token_32_bytes!!".into(),
            },
        }
    }

    /// Reject insecure or placeholder secrets outside Dev/Test environments.
    pub fn validate(&self) -> Result<()> {
        if self.source_flag.trim().is_empty() {
            return Err(ObolError::Config("OBOL_SOURCE_FLAG cannot be empty".into()));
        }
        if self.request_tax_bps > 5000 {
            return Err(ObolError::Config("OBOL_REQUEST_TAX_BPS cannot exceed 5000 (50%)".into()));
        }
        if self.env == EnvMode::Prod {
            let checks = [
                ("OBOL_PASSWORD_PEPPER", &self.secrets.password_pepper),
                ("OBOL_HMAC_KEY", &self.secrets.hmac_key),
                ("OBOL_SESSION_SECRET", &self.secrets.session_secret),
                ("OBOL_IMAGE_HMAC_KEY", &self.secrets.image_hmac_key),
                ("OBOL_ADMIN_UNLOCK_TOKEN", &self.secrets.admin_unlock_token),
            ];
            for (name, val) in checks {
                let lower = val.to_ascii_lowercase();
                if val.len() < 32
                    || lower.contains("changeme")
                    || lower.contains("dev_")
                    || lower.contains("test_")
                    || lower == "00000000000000000000000000000000"
                {
                    return Err(ObolError::Config(format!(
                        "{name} must be >= 32 random bytes and non-default in production"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prod_rejects_default_or_short_secrets() {
        let mut cfg = Config::for_testing();
        cfg.env = EnvMode::Prod;
        assert!(cfg.validate().is_err());

        cfg.secrets.password_pepper = "x".repeat(40);
        cfg.secrets.hmac_key = "y".repeat(40);
        cfg.secrets.session_secret = "z".repeat(40);
        cfg.secrets.image_hmac_key = "w".repeat(40);
        cfg.secrets.admin_unlock_token = "k".repeat(40);
        assert!(cfg.validate().is_ok());
    }
}
