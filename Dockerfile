# ==============================================================================
# Stage 1: Build React + Radix UI Dashboard
# ==============================================================================
FROM node:24-slim AS frontend-builder
WORKDIR /app/dashboard
COPY dashboard/package*.json ./
RUN npm install
COPY dashboard/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Build libmodsecurity v3 + OWASP CRS v4 (cached independently)
# ==============================================================================
FROM debian:bookworm-slim AS modsec-builder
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
FROM rust:1-bookworm AS rust-builder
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

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --bin xenon \
    && cp /app/target/release/xenon /usr/local/bin/xenon

# ==============================================================================
# Stage 4: Workspace Unit & Integration Tests (with real libmodsecurity + CRS v4)
# ==============================================================================
FROM rust-builder AS test
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo test --workspace

# ==============================================================================
# Stage 5: Minimal Runtime Image
# ==============================================================================
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcre2-8-0 libyajl2 libxml2 libcurl4 libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r xenon && useradd -r -g xenon -d /var/lib/xenon -s /sbin/nologin xenon \
    && mkdir -p /var/lib/xenon/certs /etc/xenon/rules.d/before /etc/xenon/rules.d/after \
    && chown -R xenon:xenon /var/lib/xenon /etc/xenon

COPY --from=modsec-builder /usr/local/lib/libmodsecurity.so* /usr/local/lib/
COPY --from=modsec-builder /etc/xenon/crs /etc/xenon/crs
COPY --from=rust-builder /usr/local/bin/xenon /usr/local/bin/xenon
COPY xenon.example.yaml /etc/xenon/xenon.yaml

RUN ldconfig && chown -R xenon:xenon /etc/xenon

USER xenon
EXPOSE 8080 8443 9090
ENTRYPOINT ["/usr/local/bin/xenon"]
CMD ["run", "--config", "/etc/xenon/xenon.yaml"]
