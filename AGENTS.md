# Working on Rspamd Mammoth

Read the [configuration example](config/rspamd-mammoth.example.toml)
and the [README](README.md) together. The Rust service lives in `src/`.
The Mailcow integration is in `deploy/mailcow/rspamd-mammoth.lua`.
The Lua test fixture is `tests/lua_postfilter.lua`.

## Working with examples

Use synthetic messages and fictional domains. Keep real mail, keys and
production logs out of tests and issue reports. Document changes to
configuration defaults, response fields and symbols together.

## Local checks

Use `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`,
`cargo test --locked --all-targets` and `lua tests/lua_postfilter.lua` when
relevant. Distinguish fixture tests from a live mail deployment. No live
mail or model access is needed to edit the documentation.
