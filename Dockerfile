# syntax=docker/dockerfile:1.7
FROM rust:1-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /build/target/release/rspamd-mammoth /usr/local/bin/rspamd-mammoth

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/rspamd-mammoth"]
CMD ["serve", "--config", "/etc/rspamd-mammoth/config.toml"]
