# syntax=docker/dockerfile:1.7
# Official Solid Runtime Base Image (linux/arm64 + linux/amd64)
# Minimal Debian-slim runtime base with TLS root certificates, time-zone data,
# non-root user (uid/gid 65532), and a writable /data directory for mounted volumes.

FROM debian:bookworm-slim
LABEL org.opencontainers.image.source="https://github.com/grexie/solid"
LABEL org.opencontainers.image.description="Official minimal non-root runtime base image for Solid WASI Preview 2 executables"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 65532 solid \
    && useradd -u 65532 -g 65532 -d /app -s /usr/sbin/nologin solid \
    && mkdir -p /app /data /content \
    && chown -R 65532:65532 /app /data /content

WORKDIR /app
USER 65532:65532
EXPOSE 8080
ENV PORT=8080
ENV SOLID_MOUNT=/data:/data
