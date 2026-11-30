#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
npm ci --prefix app --ignore-scripts --no-audit --no-fund
npm ci --prefix interop --ignore-scripts --no-audit --no-fund
cargo build --locked --manifest-path app/coordinator/Cargo.toml
python3 app/tests/coordinator.py
npm run --prefix app build -- --mode test
npm exec --prefix app -- playwright install chromium
npm test --prefix app
python3 app/tests/demo_smoke.py
