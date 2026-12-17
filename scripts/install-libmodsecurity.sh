#!/usr/bin/env bash
set -euo pipefail

MODSEC_VERSION="${MODSEC_VERSION:-3.0.13}"
CRS_VERSION="${CRS_VERSION:-4.11.0}"
PREFIX="${PREFIX:-/usr/local}"
CRS_DIR="${CRS_DIR:-/etc/xenon/crs}"

echo "[1/3] Installing build dependencies (Debian/Ubuntu or Arch)..."
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends \
    build-essential autoconf automake libtool pkg-config git curl ca-certificates \
    libpcre2-dev libyajl-dev libxml2-dev libcurl4-openssl-dev libssl-dev zlib1g-dev
elif command -v pacman >/dev/null 2>&1; then
  sudo pacman -Sy --needed --noconfirm \
    base-devel autoconf automake libtool pkgconf git curl pcre2 yajl libxml2 openssl
fi

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "[2/3] Building libmodsecurity v${MODSEC_VERSION}..."
mkdir -p "${WORKDIR}/modsec-src"
curl -fsSL "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v${MODSEC_VERSION}/modsecurity-v${MODSEC_VERSION}.tar.gz" \
  -o "${WORKDIR}/modsec.tar.gz"
tar -xzf "${WORKDIR}/modsec.tar.gz" -C "${WORKDIR}/modsec-src" --strip-components=1
cd "${WORKDIR}/modsec-src"
./configure --prefix="${PREFIX}" --with-pcre2 --with-yajl --with-libxml --without-curl
make -j"$(nproc)"
sudo make install
sudo ldconfig || true

echo "[3/3] Installing OWASP CRS v${CRS_VERSION} into ${CRS_DIR}..."
curl -fsSL "https://github.com/coreruleset/coreruleset/archive/refs/tags/v${CRS_VERSION}.tar.gz" \
  -o "${WORKDIR}/crs.tar.gz"
tar -xzf "${WORKDIR}/crs.tar.gz" -C "${WORKDIR}"
sudo mkdir -p "${CRS_DIR}"
sudo cp -r "${WORKDIR}/coreruleset-${CRS_VERSION}/rules" "${CRS_DIR}/"
sudo cp "${WORKDIR}/coreruleset-${CRS_VERSION}/crs-setup.conf.example" "${CRS_DIR}/crs-setup.conf"

echo "Done! libmodsecurity v${MODSEC_VERSION} and OWASP CRS v${CRS_VERSION} installed."
