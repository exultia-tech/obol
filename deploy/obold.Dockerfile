FROM rust:1.86-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
RUN cargo build --release -p obold -p obolctl

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /usr/sbin/nologin obol
COPY --from=builder /src/target/release/obold /usr/local/bin/obold
COPY --from=builder /src/target/release/obolctl /usr/local/bin/obolctl
USER obol
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/obold"]
