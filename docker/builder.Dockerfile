# syntax=docker/dockerfile:1.7
# Official Solid Builder Image (linux/arm64 + linux/amd64)
# Contains the prebuilt `solid` CLI, standalone `solid-lld`, all 22 language host plugins,
# Grexie Pages plugin, and all 6 signed `pkg-<platform>.solid-plugin` composable runtime
# plugins so `solid build` and `solid pkg --platform <any-of-6>` work 100% offline
# (`--network none`).

FROM --platform=$BUILDPLATFORM rust:1-bookworm AS wasm-plugins
RUN apt-get update && apt-get install -y --no-install-recommends \
      pkg-config libssl-dev cmake clang \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add wasm32-wasip2
WORKDIR /build
COPY Cargo.toml Cargo.lock /build/
COPY wit /build/wit
COPY crates /build/crates
COPY scripts /build/scripts
RUN mkdir -p /build/tests/integration/src /plugins \
    && printf '[package]\nname="solid-integration-tests"\nversion="0.1.0"\nedition="2021"\n' > /build/tests/integration/Cargo.toml \
    && touch /build/tests/integration/src/lib.rs
RUN --mount=type=cache,id=solid-cargo-reg-plugins,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=solid-cargo-git-plugins,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=solid-plugins-target,target=/build/target,sharing=locked \
    cargo build --release -p solid-cli --bin solid \
    && cp target/release/solid /usr/local/bin/solid \
    && SOLID_BIN=/usr/local/bin/solid bash scripts/build-lang-plugins.sh /plugins

FROM rust:1-bookworm AS cli-builder
RUN apt-get update && apt-get install -y --no-install-recommends \
      pkg-config libssl-dev cmake clang \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY Cargo.toml Cargo.lock /build/
COPY wit /build/wit
COPY crates /build/crates
RUN mkdir -p /build/tests/integration/src \
    && printf '[package]\nname="solid-integration-tests"\nversion="0.1.0"\nedition="2021"\n' > /build/tests/integration/Cargo.toml \
    && touch /build/tests/integration/src/lib.rs
ARG TARGETARCH
ARG SOLID_BUILD_RELEASE_PUBKEY_HEX=""
RUN --mount=type=cache,id=solid-cargo-reg-cli-${TARGETARCH},target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=solid-cargo-git-cli-${TARGETARCH},target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=solid-cli-target-${TARGETARCH},target=/build/target,sharing=locked \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=2 \
    CARGO_PROFILE_RELEASE_LTO=false \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    sh -ec 'if [ -n "$SOLID_BUILD_RELEASE_PUBKEY_HEX" ]; then export SOLID_BUILD_RELEASE_PUBKEY_HEX; else unset SOLID_BUILD_RELEASE_PUBKEY_HEX; fi; cargo build --release -p solid-cli --bin solid' \
    && strip /build/target/release/solid || true \
    && cp /build/target/release/solid /solid

FROM debian:bookworm-slim
LABEL org.opencontainers.image.source="https://github.com/grexie/solid"
LABEL org.opencontainers.image.description="Official Solid CLI builder image with offline lld linker, all 22 language compilers, Grexie Pages, and all 6 signed platform packaging plugins"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      tzdata \
      lld \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/solid /workspace /out
COPY --from=cli-builder /solid /opt/solid/solid
COPY --from=wasm-plugins /plugins/*.solid-plugin /opt/solid/
# Copy all 6 signed `pkg-<platform>.solid-plugin` composable runtime plugins from release stage.
# Pass `--build-context pkg-plugins=./dist/<ver>/plugins` when building official release images.
COPY --from=pkg-plugins pkg-*.solid-plugin /opt/solid/
RUN chmod 0755 /opt/solid/solid \
    && ln -sf /usr/bin/lld /opt/solid/solid-lld \
    && ln -sf /opt/solid/solid /usr/local/bin/solid
ENV SOLID_HOME=/opt/solid
ENV SOLID_PLUGIN_DIR=/opt/solid
ENV SOLID_LLD=/opt/solid/solid-lld
ENV PATH="/opt/solid:${PATH}"
WORKDIR /workspace
ENTRYPOINT ["solid"]
CMD ["--help"]
