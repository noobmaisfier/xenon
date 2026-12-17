# ==============================================================================
# Stage 1: Build React + Radix UI Dashboard
# ==============================================================================
FROM --platform=$BUILDPLATFORM node:24-slim AS frontend-builder
WORKDIR /app/dashboard
COPY dashboard/package*.json ./
RUN npm install
COPY dashboard/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Fetch OWASP CRS v4 (the SecLang rule files the WAF reads)
# ==============================================================================
FROM debian:trixie-slim AS crs-fetch
ARG CRS_VERSION=4.11.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "https://github.com/coreruleset/coreruleset/archive/refs/tags/v${CRS_VERSION}.tar.gz" -o crs.tar.gz \
    && tar -xzf crs.tar.gz \
    && mkdir -p /etc/xenon/crs \
    && cp -r "coreruleset-${CRS_VERSION}/rules" /etc/xenon/crs/ \
    && cp "coreruleset-${CRS_VERSION}/crs-setup.conf.example" /etc/xenon/crs/crs-setup.conf \
    && rm -rf crs.tar.gz "coreruleset-${CRS_VERSION}"

# ==============================================================================
# Stage 3: Rust Builder (Pingora + pure-Rust zentinel-modsec + embedded UI)
# ==============================================================================
FROM rust:1-trixie AS rust-builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=crs-fetch /etc/xenon/crs /etc/xenon/crs
ENV XENON_CRS_DIR=/etc/xenon/crs

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
COPY --from=frontend-builder /app/dashboard/dist ./dashboard/dist

ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-target-${TARGETARCH},target=/app/target \
    cargo build --release --bin xenon \
    && cp /app/target/release/xenon /usr/local/bin/xenon

# ==============================================================================
# Stage 4: Workspace Unit & Integration Tests (with the real CRS v4)
# ==============================================================================
FROM rust-builder AS test
ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-target-${TARGETARCH},target=/app/target \
    cargo test --workspace

# ==============================================================================
# Stage 5: Staging Rootfs (binary + CRS + closure of its shared libraries)
# ==============================================================================
FROM debian:trixie-slim AS runtime-deps
COPY --from=crs-fetch /etc/xenon/crs /staging/etc/xenon/crs
COPY --from=rust-builder /usr/local/bin/xenon /staging/usr/local/bin/xenon
COPY xenon.example.yaml /staging/etc/xenon/xenon.yaml

RUN mkdir -p /staging/usr/local/lib /staging/var/lib/xenon/certs \
       /staging/etc/xenon/rules.d/before /staging/etc/xenon/rules.d/after \
    && ldd /staging/usr/local/bin/xenon \
    && ldd /staging/usr/local/bin/xenon | awk '/=> \// {print $3}' | while read -r lib; do \
         name="$(basename "$lib")"; \
         case "$name" in \
           libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*|libgcc_s.so.*) \
             ;; \
           *) \
             cp -L "$lib" "/staging/usr/local/lib/$name" ;; \
         esac; \
       done \
    && chmod -R u+rwX,go+rX,go-w /staging/etc/xenon /staging/var/lib/xenon \
    && ls -lh /staging/usr/local/lib /staging/usr/local/bin

# ==============================================================================
# Stage 6: Distroless Non-Root Runtime Image (Debian 13 Trixie)
# ==============================================================================
FROM gcr.io/distroless/cc-debian13:nonroot AS runtime
LABEL org.opencontainers.image.title="Xenon" \
      org.opencontainers.image.description="High-performance Pingora reverse proxy with a pure-Rust zentinel-modsec WAF, distributed cache and dashboard" \
      org.opencontainers.image.source="https://github.com/noobmaisfier/xenon" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV LD_LIBRARY_PATH=/usr/local/lib
COPY --from=runtime-deps /staging/usr/local/lib/ /usr/local/lib/
COPY --from=runtime-deps /staging/usr/local/bin/xenon /usr/local/bin/xenon
COPY --from=runtime-deps --chown=65532:65532 /staging/var/lib/xenon /var/lib/xenon
COPY --from=runtime-deps --chown=65532:65532 /staging/etc/xenon /etc/xenon

USER 65532:65532
EXPOSE 8080 8443 9090
ENTRYPOINT ["/usr/local/bin/xenon"]
CMD ["run", "--config", "/etc/xenon/xenon.yaml"]
