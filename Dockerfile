# syntax=docker/dockerfile:1
# Build: docker build .   (optional package mirror, never stored in the image:
#   docker build --secret id=cargo_config,src=$HOME/.cargo/config.toml .)
# Keep the Rust version in step with rust-toolchain.toml.
FROM rust:1.99.0-bookworm AS builder
WORKDIR /app
# RUSTUP_TOOLCHAIN overrides rust-toolchain.toml, so rustup does not fetch rustfmt, clippy and wasm32 (not needed here).
ENV SQLX_OFFLINE=true RUSTUP_TOOLCHAIN=1.99.0
COPY . .
RUN --mount=type=secret,id=cargo_config,target=/usr/local/cargo/config.toml,required=false \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked -p rayshomar-core \
    && cp target/release/rayshomar-core /rayshomar-core

FROM debian:bookworm-slim
RUN useradd --system --no-create-home --uid 10001 rayshomar
COPY --from=builder /rayshomar-core /usr/local/bin/rayshomar-core
USER rayshomar
EXPOSE 4591
# The configuration (DATABASE_URL, CORE_INSTANCE_ID, BACKUP_RETENTION_DAYS, ...) is given at run time.
CMD ["rayshomar-core"]
