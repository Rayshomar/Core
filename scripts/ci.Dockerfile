# Use the runner's prepared Rust image as BASE for an offline rustup installation.
ARG BASE=rust:1.99.0
FROM ${BASE} AS tools
RUN --mount=type=secret,id=cargo_config,target=/usr/local/cargo/config.toml \
    cargo install --locked --root /tools --no-default-features cargo-deny --version 0.20.2 && \
    cargo install --locked --root /tools --no-default-features --features rustls,postgres sqlx-cli --version 0.9.1

FROM ${BASE}
RUN rustup component add rustfmt clippy && rustup target add wasm32-unknown-unknown
COPY --from=tools /tools/bin/ /usr/local/bin/
RUN cargo deny --version && sqlx --version && cargo sqlx --version
