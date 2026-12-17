#!/usr/bin/env bash
# Installs the OWASP CRS rule files the WAF reads (XENON_CRS_DIR, default
# /etc/xenon/crs). The WAF engine itself is a pure-Rust crates.io dependency
# (zentinel-modsec): there is nothing to build or install for it.
set -euo pipefail

CRS_VERSION="${CRS_VERSION:-4.11.0}"
CRS_DIR="${CRS_DIR:-/etc/xenon/crs}"

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "[1/2] Downloading OWASP CRS v${CRS_VERSION}..."
curl -fsSL "https://github.com/coreruleset/coreruleset/archive/refs/tags/v${CRS_VERSION}.tar.gz" \
  -o "${WORKDIR}/crs.tar.gz"
tar -xzf "${WORKDIR}/crs.tar.gz" -C "${WORKDIR}"

echo "[2/2] Installing into ${CRS_DIR}..."
sudo mkdir -p "${CRS_DIR}"
sudo cp -r "${WORKDIR}/coreruleset-${CRS_VERSION}/rules" "${CRS_DIR}/"
sudo cp "${WORKDIR}/coreruleset-${CRS_VERSION}/crs-setup.conf.example" "${CRS_DIR}/crs-setup.conf"

echo "Done! OWASP CRS v${CRS_VERSION} installed into ${CRS_DIR}."
