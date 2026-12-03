# syntax=docker/dockerfile:1
#
# Three-stage build:
#
#   1. `rust:1.88-slim` compiles the binary.
#   2. `debian:12-slim` resolves a security-patched libssl3 against the
#      Debian security archive, then stages its .so files plus the
#      dpkg metadata under /payload/ in the arch-matched layout.
#   3. `gcr.io/distroless/cc-debian12:nonroot` is the runtime, with the
#      /payload overlay applied so the stock distroless libssl3 is
#      replaced by the security-patched build.
#
# Trivy baseline (h2ck.me v1 NEXT-TASKS T-12): the previous
# `debian:13.6-slim` runtime reported 59 HIGH + 3 CRITICAL CVEs from
# the base image alone. Distroless brings that down to whatever
# jsonwebtoken / sqlx / reqwest crates surface plus glibc / openssl —
# a much smaller list, most of it TIM's own dep tree.
#
# libssl3 overlay (v0.7.0-alpha / CVE-2026-84782 / HIGH): the stock
# `gcr.io/distroless/cc-debian12:nonroot` ships libssl3
# 3.0.20-1~deb12u2, which Trivy flags for CVE-2026-84782 (openssl
# DTLS handshake retransmission information disclosure). TIM's HTTPS
# stack is reqwest + native-tls + libssl3 over TCP; TIM never opens a
# UDP socket, never speaks DTLS, so the CVE is not reachable in
# practice. Rather than carry a `.trivyignore` with a rationale the
# daily security scan would then obscure, overlay the patched
# .so files (plus the matching dpkg status entry so Trivy sees the
# fixed version) from `debian:12-slim` where the Debian security
# archive has already shipped the fix (3.0.22-1~deb12u2+). The
# overlay is per-arch — buildx pulls the arch-matching `debian:12-slim`
# for every `--platform` target so the `.so` files match the runtime
# arch bit-for-bit.
#
# Zero-shell means the container HEALTHCHECK must exec the tim binary
# directly: `tim healthcheck` probes /health via reqwest.

FROM rust:1.88-slim AS builder
WORKDIR /build

RUN apt-get update && apt-get install -y \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
# src/preflight/banned_defaults.rs loads this via include_str!; without
# it the builder fails `cargo build --release` with "No such file or
# directory".
COPY preflight ./preflight
RUN cargo build --release

# libssl3 overlay stage — see header comment for the "why".
# `--platform=$TARGETPLATFORM` guarantees apt resolves the arch
# matching the final runtime stage; the normalised `/payload`
# tree mirrors the exact `/usr/lib/<triplet>/` layout the
# distroless runtime expects.
FROM --platform=$TARGETPLATFORM debian:12-slim AS libssl-patch
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && set -eux \
    && TRIPLET="$(basename /usr/lib/*-linux-gnu)" \
    && mkdir -p "/payload/usr/lib/${TRIPLET}" /payload/var/lib/dpkg/status.d \
    && cp -L "/usr/lib/${TRIPLET}/libssl.so.3" \
             "/payload/usr/lib/${TRIPLET}/libssl.so.3" \
    && cp -L "/usr/lib/${TRIPLET}/libcrypto.so.3" \
             "/payload/usr/lib/${TRIPLET}/libcrypto.so.3" \
    # Update dpkg metadata so scanners (Trivy, Grype, etc.) see the
    # patched Version and report no CVE, not the stock distroless
    # version string. Distroless uses one file per package under
    # /var/lib/dpkg/status.d/; the trailing newlines match the
    # format dpkg-query produces.
    && dpkg-query -s libssl3 > /payload/var/lib/dpkg/status.d/libssl3 \
    && printf '\n' >> /payload/var/lib/dpkg/status.d/libssl3

# Distroless :nonroot runs as UID 65532; no root, no shell, no apt.
# `cc-debian12` includes glibc + libgcc + libstdc++ + libssl3 for
# TIM's native-tls / openssl runtime linkage.
FROM --platform=$TARGETPLATFORM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app

# Overlay the patched libssl3 + libcrypto3 + dpkg metadata. The
# /payload tree mirrors /usr/lib/<triplet>/… so the libs land at
# the exact paths the distroless dynamic loader already expects.
COPY --from=libssl-patch /payload/ /

COPY --from=builder /build/target/release/tim /app/tim
# Ship the demo self-contained: tim.yaml + migrations baked in.
# Operators bind-mount over any of these to override.
COPY tim.yaml /app/tim.yaml
COPY migrations /app/migrations

EXPOSE 8085
USER nonroot:nonroot

# HEALTHCHECK lives in docker-compose.yml so both the compose stack
# and Kubernetes operators pick it up. Distroless has no shell for
# CMD-SHELL — compose uses the CMD-array form, invoking
# `tim healthcheck` directly.

# No tini: TIM is a single-process axum server that does not fork.
# The child-reaping role tini plays for multi-process containers is a
# no-op here; K8s / `docker run --init` cover the PID-1 signal
# forwarding role if needed.
ENTRYPOINT ["/app/tim"]
CMD ["--config", "/app/tim.yaml", "serve"]
