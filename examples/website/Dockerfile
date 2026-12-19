# syntax=docker/dockerfile:1
# Multi-stage build producing a hardened, non-root container carrying ONLY
# the single self-contained `solid pkg` executable (`solid-website`).

FROM rust:1-bookworm AS builder

WORKDIR /src

# Install wasm32-wasip2 target for compiling guest components.
RUN rustup target add wasm32-wasip2

COPY Cargo.toml SPEC.md README.md ./
COPY wit ./wit
COPY crates ./crates
COPY examples ./examples
COPY tests/integration/Cargo.toml ./tests/integration/Cargo.toml
COPY tests/integration/src ./tests/integration/src

# Build release solid CLI + compile & package all examples + website bundle.
# BuildKit cache mounts keep incremental rebuilds fast (~20s).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    bash /src/examples/build-all.sh && \
    mkdir -p /out && \
    cp /src/dist/solid-website /out/solid-website && \
    chmod 0755 /out/solid-website

# Minimal hardened runtime image — single self-booting solid-website binary, non-root UID 65532.
FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --uid 65532 --no-create-home --shell /usr/sbin/nologin solid

COPY --from=builder /out/solid-website /usr/local/bin/solid-website

USER 65532:65532
ENV PORT=8080
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/solid-website"]
