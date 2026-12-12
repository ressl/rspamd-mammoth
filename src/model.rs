use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Structured payload sent by the thin Rspamd Lua postfilter to `POST /v1/classify`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClassifyRequest {
    /// Rspamd queue ID or message ID for correlation (optional).
    #[serde(default)]
    pub queue_id: Option<String>,
    #[serde(default)]
    pub message_id: Option<String>,
    /// MIME From header (display name + address).
    #[serde(default)]
    pub from: String,
    /// Envelope MAIL FROM / SMTP sender (if available).
    #[serde(default)]
    pub envelope_from: Option<String>,
    #[serde(default)]
    pub reply_to: Option<String>,
    #[serde(default)]
    pub subject: String,
    /// Extracted plain/stripped text body of the message.
    #[serde(default)]
    pub body: String,
    /// Distinct URL hostnames extracted by Rspamd.
    #[serde(default)]
    pub url_domains: Vec<String>,
    /// Attachment file extensions extracted by Rspamd (e.g. "pdf", "html", "zip").
    #[serde(default)]
    pub attachment_extensions: Vec<String>,
    /// Trusted server-generated authentication & symbol evidence from Rspamd.
    #[serde(default)]
    pub server_evidence: ServerEvidence,
    /// Optional existing Rspamd score & GPT_SPAM score for shadow-mode side-by-side audits.
    #[serde(default)]
    pub rspamd_score: Option<f64>,
    #[serde(default)]
    pub existing_gpt_probability: Option<f64>,
}

/// Trusted mail-server authentication evidence produced by Rspamd, never by the sender.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ServerEvidence {
    #[serde(default)]
    pub spf: Option<String>,
    #[serde(default)]
    pub dkim: Option<String>,
    #[serde(default)]
    pub dmarc: Option<String>,
    #[serde(default)]
    pub from_domain: Option<String>,
    #[serde(default)]
    pub envelope_domain: Option<String>,
    #[serde(default)]
    pub reply_to_domain: Option<String>,
    #[serde(default)]
    pub dkim_domains: Vec<String>,
    /// Selected trusted server-side flags (e.g. "PHISHING", "FORGED_SENDER", "FREEMAIL_FROM").
    #[serde(default)]
    pub flags: Vec<String>,
}

/// Text-obfuscation telemetry computed in Rust before sending to Mammoth.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ObfuscationTelemetry {
    pub zero_width_chars: usize,
    pub bidi_override_chars: usize,
    pub control_chars_stripped: usize,
    pub mixed_script_in_subject_or_from: bool,
}

/// Calibrated probabilities returned by Mammoth-1 (or mapped from the fallback LLM).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct SignalScores {
    pub phishing: f64,
    pub scam_bec: f64,
    pub spam_bulk: f64,
    pub prompt_injection: f64,
    pub legit_transactional: f64,
    pub category: String,
    #[serde(default)]
    pub category_probabilities: BTreeMap<String, f64>,
}

/// One Rspamd symbol to be inserted by the Lua postfilter.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct SymbolHit {
    pub name: String,
    /// Effective score applied by Rspamd (`0.0` when `shadow_mode = true`).
    pub score: f64,
    /// What the score *would* be if active mode were enabled (great for shadow analytics).
    pub active_score: f64,
    /// Calibrated probability `[0.0, 1.0]` that triggered this symbol.
    /// Category-only newsletters use 0.0 and omit the p option if no value was supplied.
    pub probability: f64,
    /// Compact option string shown inside Rspamd history, e.g. `"p=0.94;cat=phishing"`.
    pub option: String,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BackendSource {
    Mammoth,
    FallbackLlm,
}

/// Response returned by `POST /v1/classify` to Rspamd's Lua hook.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClassifyResponse {
    pub verdict: String,
    pub shadow_mode: bool,
    pub cached: bool,
    pub backend: BackendSource,
    pub latency_ms: u64,
    pub content_hash: String,
    pub signals: SignalScores,
    pub obfuscation: ObfuscationTelemetry,
    pub symbols: Vec<SymbolHit>,
    /// Convenience summary suitable for optional `X-Mammoth-Verdict` header or logging.
    pub summary: String,
}

/// Privacy-safe structured audit record written to JSONL and consumable by `rspamd-mammoth replay`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuditRecord {
    pub ts: String,
    pub queue_id: Option<String>,
    pub content_hash: String,
    pub from_domain: Option<String>,
    pub subject: Option<String>,
    pub shadow_mode: bool,
    pub cached: bool,
    pub backend: BackendSource,
    pub latency_ms: u64,
    pub verdict: String,
    pub signals: SignalScores,
    pub obfuscation: ObfuscationTelemetry,
    pub symbols: Vec<SymbolHit>,
    pub rspamd_score: Option<f64>,
    pub existing_gpt_probability: Option<f64>,
}
