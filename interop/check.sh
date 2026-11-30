#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
node --version
npm --version
cargo --version
# Lockfiles are mandatory; verification never regenerates fixtures or locks.
npm ci --ignore-scripts --no-audit --no-fund
npm test
python3 check_hkdf.py
cargo run --locked --manifest-path rust/Cargo.toml -- vectors.json
echo "PASS identity/tree compatibility profile"
