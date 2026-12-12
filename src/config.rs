use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub mammoth: MammothConfig,
    pub fallback: FallbackConfig,
    pub cache: CacheConfig,
    pub circuit_breaker: CircuitBreakerConfig,
    pub sanitize: SanitizeConfig,
    pub policy: PolicyConfig,
    pub audit: AuditConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind: String,
    pub max_body_bytes: usize,
    pub max_concurrency: usize,
    pub request_timeout_ms: u64,
    pub auth_token_file: Option<PathBuf>,
    pub auth_token_env: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct MammothConfig {
    pub url: String,
    pub model: String,
    pub timeout_ms: u64,
    pub debias: u8,
    pub api_key_file: Option<PathBuf>,
    pub api_key_env: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct FallbackConfig {
    pub enabled: bool,
    pub url: String,
    pub model: String,
    pub timeout_ms: u64,
    pub max_tokens: u32,
    pub api_key_file: Option<PathBuf>,
    pub api_key_env: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct CacheConfig {
    pub enabled: bool,
    pub capacity: usize,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,
    pub cooldown_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct SanitizeConfig {
    pub max_subject_chars: usize,
    pub max_body_chars: usize,
    pub max_url_domains: usize,
    pub max_attachments: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub shadow_mode: bool,
    pub phishing_threshold: f64,
    pub phishing_weight: f64,
    pub scam_bec_threshold: f64,
    pub scam_bec_weight: f64,
    pub spam_bulk_threshold: f64,
    pub spam_bulk_weight: f64,
    pub prompt_injection_threshold: f64,
    pub prompt_injection_weight: f64,
    pub legit_tx_threshold: f64,
    pub legit_tx_weight: f64,
    pub newsletter_threshold: f64,
    pub uncertain_low: f64,
    pub uncertain_high: f64,
    pub obfuscation_min_chars: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AuditConfig {
    pub enabled: bool,
    pub path: PathBuf,
    pub include_subject: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:8080".to_string(),
            max_body_bytes: 256 * 1024,
            max_concurrency: 16,
            request_timeout_ms: 6000,
            auth_token_file: None,
            auth_token_env: Some("RSPAMD_MAMMOTH_AUTH_TOKEN".to_string()),
        }
    }
}

impl Default for MammothConfig {
    fn default() -> Self {
        Self {
            url: "http://localhost:8000/v1/systemone".to_string(),
            model: "mammoth-1".to_string(),
            timeout_ms: 6000,
            debias: 1,
            api_key_file: Some(PathBuf::from("/run/secrets/mammoth_api_key")),
            api_key_env: Some("MAMMOTH_API_KEY".to_string()),
        }
    }
}

impl Default for FallbackConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: "https://api.openai.com/v1/chat/completions".to_string(),
            model: "gpt-4o-mini".to_string(),
            timeout_ms: 5000,
            max_tokens: 256,
            api_key_file: Some(PathBuf::from("/run/secrets/fallback_api_key")),
            api_key_env: Some("FALLBACK_API_KEY".to_string()),
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            capacity: 4096,
            ttl_secs: 300,
        }
    }
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            cooldown_secs: 30,
        }
    }
}

impl Default for SanitizeConfig {
    fn default() -> Self {
        Self {
            max_subject_chars: 512,
            max_body_chars: 6000,
            max_url_domains: 30,
            max_attachments: 20,
        }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            shadow_mode: true,
            phishing_threshold: 0.83,
            phishing_weight: 10.0,
            scam_bec_threshold: 0.75,
            scam_bec_weight: 10.0,
            spam_bulk_threshold: 0.65,
            spam_bulk_weight: 4.5,
            prompt_injection_threshold: 0.65,
            prompt_injection_weight: 6.0,
            legit_tx_threshold: 0.80,
            legit_tx_weight: -2.5,
            newsletter_threshold: 0.70,
            uncertain_low: 0.35,
            uncertain_high: 0.65,
            obfuscation_min_chars: 6,
        }
    }
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: PathBuf::from("/var/log/rspamd-mammoth/audit.jsonl"),
            include_subject: false,
        }
    }
}

/// Runtime secrets loaded strictly from files or environment variables (never serialized or logged).
#[derive(Clone, Default)]
pub struct ResolvedSecrets {
    pub mammoth_api_key: Option<String>,
    pub fallback_api_key: Option<String>,
    pub server_auth_token: Option<String>,
}

impl std::fmt::Debug for ResolvedSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedSecrets")
            .field(
                "mammoth_api_key",
                &self.mammoth_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "fallback_api_key",
                &self.fallback_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "server_auth_token",
                &self.server_auth_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

fn read_secret(file: Option<&Path>, env_name: Option<&str>) -> Option<String> {
    if let Some(env_key) = env_name {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(path) = file {
        if let Ok(raw) = fs::read_to_string(path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn check_prob(name: &str, v: f64) -> Result<(), ConfigError> {
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        return Err(ConfigError::Validation(format!(
            "{name} must be within [0.0, 1.0], got {v}"
        )));
    }
    Ok(())
}

impl AppConfig {
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let mut cfg: Self = toml::from_str(&raw)?;
        cfg.apply_env_overrides();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(bind) = std::env::var("RSPAMD_MAMMOTH_BIND") {
            if !bind.trim().is_empty() {
                self.server.bind = bind.trim().to_string();
            }
        }
        if let Ok(url) = std::env::var("MAMMOTH_URL") {
            if !url.trim().is_empty() {
                self.mammoth.url = url.trim().to_string();
            }
        }
        if let Ok(shadow) = std::env::var("MAMMOTH_SHADOW_MODE") {
            match shadow.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => self.policy.shadow_mode = true,
                "0" | "false" | "no" => self.policy.shadow_mode = false,
                _ => {}
            }
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.server.max_body_bytes < 4096 {
            return Err(ConfigError::Validation(
                "server.max_body_bytes must be >= 4096".into(),
            ));
        }
        if self.server.max_concurrency == 0 {
            return Err(ConfigError::Validation(
                "server.max_concurrency must be >= 1".into(),
            ));
        }
        if self.mammoth.url.trim().is_empty() {
            return Err(ConfigError::Validation(
                "mammoth.url must not be empty".into(),
            ));
        }
        if self.mammoth.timeout_ms < 200 {
            return Err(ConfigError::Validation(
                "mammoth.timeout_ms must be >= 200".into(),
            ));
        }
        if self.mammoth.debias == 0 || self.mammoth.debias > 5 {
            return Err(ConfigError::Validation(
                "mammoth.debias must be between 1 and 5".into(),
            ));
        }
        if self.circuit_breaker.failure_threshold == 0 {
            return Err(ConfigError::Validation(
                "circuit_breaker.failure_threshold must be >= 1".into(),
            ));
        }
        check_prob("policy.phishing_threshold", self.policy.phishing_threshold)?;
        check_prob("policy.scam_bec_threshold", self.policy.scam_bec_threshold)?;
        check_prob(
            "policy.spam_bulk_threshold",
            self.policy.spam_bulk_threshold,
        )?;
        check_prob(
            "policy.prompt_injection_threshold",
            self.policy.prompt_injection_threshold,
        )?;
        check_prob("policy.legit_tx_threshold", self.policy.legit_tx_threshold)?;
        check_prob(
            "policy.newsletter_threshold",
            self.policy.newsletter_threshold,
        )?;
        check_prob("policy.uncertain_low", self.policy.uncertain_low)?;
        check_prob("policy.uncertain_high", self.policy.uncertain_high)?;
        if self.policy.uncertain_low >= self.policy.uncertain_high {
            return Err(ConfigError::Validation(
                "policy.uncertain_low must be < policy.uncertain_high".into(),
            ));
        }
        for (name, weight) in [
            ("phishing_weight", self.policy.phishing_weight),
            ("scam_bec_weight", self.policy.scam_bec_weight),
            ("spam_bulk_weight", self.policy.spam_bulk_weight),
            (
                "prompt_injection_weight",
                self.policy.prompt_injection_weight,
            ),
            ("legit_tx_weight", self.policy.legit_tx_weight),
        ] {
            // The policy rounds at hundredths before returning a score.
            if !(weight * 100.0).is_finite() {
                return Err(ConfigError::Validation(format!(
                    "policy.{name} must remain finite when rounded to hundredths"
                )));
            }
        }
        if self.policy.legit_tx_weight > 0.0 {
            return Err(ConfigError::Validation(
                "policy.legit_tx_weight must be <= 0.0 (protective score)".into(),
            ));
        }
        Ok(())
    }

    pub fn resolve_secrets(&self) -> ResolvedSecrets {
        ResolvedSecrets {
            mammoth_api_key: read_secret(
                self.mammoth.api_key_file.as_deref(),
                self.mammoth.api_key_env.as_deref(),
            ),
            fallback_api_key: read_secret(
                self.fallback.api_key_file.as_deref(),
                self.fallback.api_key_env.as_deref(),
            ),
            server_auth_token: read_secret(
                self.server.auth_token_file.as_deref(),
                self.server.auth_token_env.as_deref(),
            ),
        }
    }

    /// Live commands need a usable fallback when one has been requested.
    /// Replay only reads local records and does not use either client.
    pub fn checked_secrets(&self) -> Result<ResolvedSecrets, ConfigError> {
        let secrets = self.resolve_secrets();
        if self.fallback.enabled && secrets.fallback_api_key.is_none() {
            return Err(ConfigError::Validation(
                "fallback.enabled requires a non-empty fallback API key".into(),
            ));
        }
        Ok(secrets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_all_weights_before_rounding() {
        let mut cfg = AppConfig::default();
        cfg.validate().unwrap();
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1e307] {
            cfg.policy.legit_tx_weight = value;
            assert!(cfg.validate().is_err());
        }
        for field in [
            "phishing_weight",
            "scam_bec_weight",
            "spam_bulk_weight",
            "prompt_injection_weight",
        ] {
            let cfg: AppConfig = toml::from_str(&format!("[policy]\n{field} = 1.0e307")).unwrap();
            assert!(cfg.validate().is_err(), "{field}");
        }
    }

    #[test]
    fn fallback_key_is_required_only_for_enabled_live_use() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("fallback.key");
        let mut cfg = AppConfig::default();
        cfg.fallback.api_key_env = None;
        cfg.fallback.api_key_file = Some(key.clone());
        cfg.checked_secrets().unwrap();
        cfg.fallback.enabled = true;
        cfg.validate().unwrap();
        assert!(cfg.checked_secrets().is_err());
        fs::write(&key, " \n").unwrap();
        assert!(cfg.checked_secrets().is_err());
        fs::write(&key, "test-key\n").unwrap();
        assert_eq!(
            cfg.checked_secrets().unwrap().fallback_api_key.as_deref(),
            Some("test-key")
        );
    }
}
