use async_trait::async_trait;
use obol_core::ObolError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedLogReport {
    pub verifier: String,
    pub score: i16,
    pub checksum_ok: bool,
    pub details: Vec<String>,
    pub sha256_hex: String,
}

#[derive(Debug, Clone)]
pub struct ProxiedImage {
    pub content_type: String,
    pub bytes: Vec<u8>,
}

#[async_trait]
pub trait SandboxBridge: Send + Sync {
    async fn parse_log(&self, raw_log: &[u8]) -> Result<ParsedLogReport, ObolError>;
    async fn proxy_image(&self, url: &str, width: u16, height: u16) -> Result<ProxiedImage, ObolError>;
}

pub struct HttpSandboxClient {
    base_url: String,
    client: reqwest::Client,
}

impl HttpSandboxClient {
    pub fn new(base_url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("reqwest client builds");
        Self { base_url, client }
    }
}

#[async_trait]
impl SandboxBridge for HttpSandboxClient {
    async fn parse_log(&self, raw_log: &[u8]) -> Result<ParsedLogReport, ObolError> {
        let resp = self
            .client
            .post(format!("{}/parse-log", self.base_url.trim_end_matches('/')))
            .body(raw_log.to_vec())
            .send()
            .await
            .map_err(|e| ObolError::Validation(format!("sandbox unreachable: {e}")))?;
        if !resp.status().is_success() {
            return Err(ObolError::Validation(format!(
                "log parsing rejected with {}",
                resp.status()
            )));
        }
        resp.json::<ParsedLogReport>()
            .await
            .map_err(|e| ObolError::Validation(format!("bad sandbox payload: {e}")))
    }

    async fn proxy_image(&self, url: &str, width: u16, height: u16) -> Result<ProxiedImage, ObolError> {
        let resp = self
            .client
            .post(format!("{}/proxy-image", self.base_url.trim_end_matches('/')))
            .json(&serde_json::json!({ "url": url, "width": width, "height": height }))
            .send()
            .await
            .map_err(|e| ObolError::Validation(format!("sandbox unreachable: {e}")))?;
        if !resp.status().is_success() {
            return Err(ObolError::Validation(format!(
                "image proxy rejected with {}",
                resp.status()
            )));
        }
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ObolError::Validation(format!("bad image bytes: {e}")))?
            .to_vec();
        Ok(ProxiedImage {
            content_type: ct,
            bytes,
        })
    }
}

#[derive(Default)]
pub struct LocalTestSandbox;

#[async_trait]
impl SandboxBridge for LocalTestSandbox {
    async fn parse_log(&self, raw_log: &[u8]) -> Result<ParsedLogReport, ObolError> {
        let text = String::from_utf8_lossy(raw_log);
        let verifier = if text.contains("OBOL-VERIFY") {
            "OBOL-VERIFY"
        } else if text.contains("SHA256SUMS") || text.contains("-----BEGIN PGP SIGNATURE-----") {
            "SHA256SUMS"
        } else {
            "unknown"
        };
        let score = if verifier == "unknown" { 0 } else { 100 };
        let checksum_ok = text.contains("Checksum:")
            || text.contains("Verification OK")
            || text.contains(": OK");
        Ok(ParsedLogReport {
            verifier: verifier.into(),
            score,
            checksum_ok,
            details: vec![],
            sha256_hex: hex::encode(obol_core::crypto::sha256_bytes(raw_log)),
        })
    }

    async fn proxy_image(&self, url: &str, _width: u16, _height: u16) -> Result<ProxiedImage, ObolError> {
        if url.ends_with(".svg") {
            return Err(ObolError::Validation("SVG disallowed in image proxy".into()));
        }
        // Minimal valid 1x1 PNG bytes for test mode
        Ok(ProxiedImage {
            content_type: "image/png".into(),
            bytes: vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
        })
    }
}
