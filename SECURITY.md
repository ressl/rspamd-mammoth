# Security policy

## Report a concern privately

[Send a private report on GitHub](https://github.com/ressl/rspamd-mammoth/security/advisories/new)
or contact [Robert Ressl](mailto:rr@ressl.ch) with the subject
`Rspamd Mammoth security`. Please keep sensitive details out of public
issues and pull requests. English and German are welcome.

Include the affected version or commit and a brief description of the impact.
Use fictional mail and synthetic domains. Omit message bodies, real headers,
addresses, API keys, production configuration and full mail logs.

## Scope

This policy covers the Rust sidecar and the supplied Rspamd integration.
The [latest release](https://github.com/ressl/rspamd-mammoth/releases/latest)
is the reference for fixes. For a development build include the commit ID.
Report problems in upstream Rspamd or an external service directly to the
respective maintainer through its private reporting process.

## Security Design Principles

- `#![forbid(unsafe_code)]` across the entire Rust crate.
- Strict separation between trusted mail-server metadata (`server_evidence`, `obfuscation_telemetry`) and untrusted external email fields (`untrusted_email`).
- Hard HTTP body size limits (`256 KiB` default), per-field truncation, and bounded upstream concurrency to prevent memory or GPU exhaustion from hostile messages.
- Secret files (`chmod 0400`) or environment variables only; secrets are redacted in `Debug` output and never written to logs.
- Privacy-first audit logging: raw email bodies are never written to the audit log, and subject logging is disabled by default (`include_subject = false`).
- Fail-open operation with strict timeouts so mail delivery is never blocked if the AI backend is unreachable.
