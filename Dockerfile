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
# Stage 2: Build libmodsecurity v3 + OWASP CRS v4 (cached independently)
# ==============================================================================
FROM debian:trixie-slim AS modsec-builder
ARG MODSEC_VERSION=3.0.13
ARG CRS_VERSION=4.11.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential autoconf automake libtool pkg-config ca-certificates curl \
    libpcre2-dev libyajl-dev libxml2-dev libcurl4-openssl-dev libssl-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/build
RUN mkdir -p /tmp/build/src \
    && curl -fsSL "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v${MODSEC_VERSION}/modsecurity-v${MODSEC_VERSION}.tar.gz" -o modsec.tar.gz \
    && tar -xzf modsec.tar.gz -C /tmp/build/src --strip-components=1 \
    && cd /tmp/build/src \
    && ./configure --prefix=/usr/local --with-pcre2 --with-yajl --with-libxml --without-curl \
    && make -j"$(nproc)" \
    && make install \
    && ldconfig \
    && rm -rf /tmp/build/*

RUN curl -fsSL "https://github.com/coreruleset/coreruleset/archive/refs/tags/v${CRS_VERSION}.tar.gz" -o crs.tar.gz \
    && tar -xzf crs.tar.gz \
    && mkdir -p /etc/xenon/crs \
    && cp -r "coreruleset-${CRS_VERSION}/rules" /etc/xenon/crs/ \
    && cp "coreruleset-${CRS_VERSION}/crs-setup.conf.example" /etc/xenon/crs/crs-setup.conf \
    && rm -rf /tmp/build

# ==============================================================================
# Stage 3: Rust Builder (Pingora + libmodsecurity v3 + embedded UI)
# ==============================================================================
FROM rust:1-trixie AS rust-builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake pkg-config clang libclang-dev libssl-dev \
    libpcre2-dev libyajl-dev libxml2-dev libcurl4-openssl-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=modsec-builder /usr/local /usr/local
COPY --from=modsec-builder /etc/xenon/crs /etc/xenon/crs
RUN ldconfig

ENV PKG_CONFIG_PATH=/usr/local/lib/pkgconfig
ENV LD_LIBRARY_PATH=/usr/local/lib
ENV XENON_CRS_DIR=/etc/xenon/crs

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
COPY --from=frontend-builder /app/dashboard/dist ./dashboard/dist

ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-target-${TARGETARCH},target=/app/target \
    cargo build --release --bin xenon \
    && cp /app/target/release/xenon /usr/local/bin/xenon \
    && find /usr/local/lib -maxdepth 1 -type f -name 'libmodsecurity.so*' -exec strip --strip-unneeded {} +

# ==============================================================================
# Stage 4: Workspace Unit & Integration Tests (with real libmodsecurity + CRS v4)
# ==============================================================================
FROM rust-builder AS test
ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-target-${TARGETARCH},target=/app/target \
    cargo test --workspace

# ==============================================================================
# Stage 5: Collect Runtime Shared Libraries & Staging Rootfs
# ==============================================================================
FROM debian:trixie-slim AS runtime-deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcre2-8-0 libyajl2 libxml2 zlib1g \
    && rm -rf /var/lib/apt/lists/*

# Copy directory (not glob) so BuildKit preserves libmodsecurity soname symlinks
COPY --from=rust-builder /usr/local/lib/ /tmp/modsec-lib/
COPY --from=modsec-builder /etc/xenon/crs /staging/etc/xenon/crs
COPY --from=rust-builder /usr/local/bin/xenon /staging/usr/local/bin/xenon
COPY xenon.example.yaml /staging/etc/xenon/xenon.yaml

RUN cp -a /tmp/modsec-lib/libmodsecurity.so* /usr/local/lib/ \
    && rm -rf /tmp/modsec-lib \
    && ldconfig \
    && mkdir -p /staging/usr/local/lib /staging/var/lib/xenon/certs \
       /staging/etc/xenon/rules.d/before /staging/etc/xenon/rules.d/after \
    && cp -a /usr/local/lib/libmodsecurity.so* /staging/usr/local/lib/ \
    && ldd /staging/usr/local/bin/xenon \
    && ldd /staging/usr/local/bin/xenon | awk '/=> \// {print $3}' | while read -r lib; do \
         name="$(basename "$lib")"; \
         case "$name" in \
           libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*|libgcc_s.so.*|libstdc++.so.*|libssl.so.*|libcrypto.so.*|libz.so.*|libzstd.so.*|libmodsecurity.so.*) \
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
      org.opencontainers.image.description="High-performance Pingora Reverse Proxy, libmodsecurity v3 WAF, Distributed Cache & Dashboard" \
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
