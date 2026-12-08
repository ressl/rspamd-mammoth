# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `rspamd-mammoth` (such as a prompt-injection bypass, DoS vector, auth bypass, or panic in untrusted input parsing), please report it privately via GitHub Security Advisories on this repository instead of opening a public issue.

## Security Design Principles

- `#![forbid(unsafe_code)]` across the entire Rust crate.
- Strict separation between trusted mail-server metadata (`server_evidence`, `obfuscation_telemetry`) and untrusted external email fields (`untrusted_email`).
- Hard HTTP body size limits (`256 KiB` default), per-field truncation, and bounded upstream concurrency to prevent memory or GPU exhaustion from hostile messages.
- Secret files (`chmod 0400`) or environment variables only; secrets are redacted in `Debug` output and never written to logs.
- Privacy-first audit logging: raw email bodies are never written to the audit log, and subject logging is disabled by default (`include_subject = false`).
- Fail-open operation with strict timeouts so mail delivery is never blocked if the AI backend is unreachable.
