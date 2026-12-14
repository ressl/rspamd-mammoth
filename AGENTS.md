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

## Documentation and releases

Keep the example in [README.md](README.md) and the unreleased section in [CHANGELOG.md](CHANGELOG.md) current. Stage the changed guides, then follow the [index refresh instructions](https://github.com/ressl/.github/blob/9b3abcb83ca5d36ce42f20208f8bea1dc4857e49/project-checks/README.md) to update `llms.txt`. Preserve its curated introduction.

Use a [Semantic Versioning](https://semver.org/) tag such as `v1.2.3` or `v1.2.3-rc.1` for new releases. Attach any packaged files to the draft before publication. Publishing a release starts the source inventory and signed checksum workflow. Run **Release verification** manually to preview the inventory and checksums without publishing. Leave releases to the maintainer.
