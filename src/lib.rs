#![forbid(unsafe_code)]
//! `rspamd-mammoth` — High-performance Rust sidecar for System-1 email spam,
//! phishing, BEC, and prompt-injection classification in Rspamd via
//! `baselabs/mammoth-1`.

pub mod audit;
pub mod cache;
pub mod circuit_breaker;
pub mod config;
pub mod mammoth_client;
pub mod metrics;
pub mod model;
pub mod policy;
pub mod sanitize;
pub mod server;
