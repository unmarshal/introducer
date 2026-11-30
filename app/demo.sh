#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
npm ci --prefix app --ignore-scripts --no-audit --no-fund
npm run --prefix app build
cargo build --locked --manifest-path app/coordinator/Cargo.toml
binary=app/coordinator/target/debug/introducer-local
if [[ -n "${INTRODUCER_EXPIRY:-}" ]]; then
  "$binary" init "$INTRODUCER_EXPIRY"
else
  "$binary" init
fi
"$binary" mint local-demo 3 | python3 -c '
import json, os, sys
c=json.load(sys.stdin)
print("Public DEV fixture key. Never use these credentials outside this local demo.")
print("Trusted manifest fingerprint:", c["fingerprint"])
for code in c["codes"]:
    print("http://127.0.0.1:"+os.environ.get("INTRODUCER_PORT","8787")+"/#f="+c["fingerprint"]+"&code="+code)
print("After redemption, in another terminal: bash app/operator.sh seal")
'
exec "$binary" serve "${INTRODUCER_PORT:-8787}"
