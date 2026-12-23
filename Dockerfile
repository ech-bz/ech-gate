FROM docker.io/lukemathwalker/cargo-chef:0.1.77-rust-1.94.1-slim-bookworm AS cargo-chef

FROM docker.io/library/rust:1.100.1-slim-bookworm AS chef
WORKDIR /src
COPY --from=cargo-chef /usr/local/cargo/bin/cargo-chef /usr/local/cargo/bin/cargo-chef

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS server-build
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --locked --release --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/
RUN cargo build --locked --release

FROM docker.io/library/debian:bookworm-slim AS server
COPY --from=server-build /src/target/release/ech-gate /usr/local/bin/ech-gate
USER 65532:65532
ENV ECH_GATE_BIND=0.0.0.0
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ech-gate"]
