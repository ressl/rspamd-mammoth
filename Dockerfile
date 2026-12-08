# syntax=docker/dockerfile:1.7
FROM rust:1-bookworm AS builder

WORKDIR /build
COPY Cargo.toml ./
# Pre-warm dependency build layer
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release --locked 2>/dev/null || cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /build/target/release/rspamd-mammoth /usr/local/bin/rspamd-mammoth

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/rspamd-mammoth"]
CMD ["serve", "--config", "/etc/rspamd-mammoth/config.toml"]
