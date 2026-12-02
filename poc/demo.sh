#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
umask 077

case "${1:---fresh}" in
  --fresh|--reuse) mode="${1:---fresh}" ;;
  *) echo 'Usage: bash poc/demo.sh [--fresh|--reuse]' >&2; exit 2 ;;
esac
if [[ "$#" -gt 1 ]]; then
  echo 'Usage: bash poc/demo.sh [--fresh|--reuse]' >&2
  exit 2
fi

mkdir -p .demo-data
if [[ "$mode" == --reuse ]]; then
  run_dir="$PWD/.demo-data/reuse"
  mkdir -p "$run_dir"
  export DEPLOYMENT_ID=introducer-local
else
  run_dir="$(mktemp -d "$PWD/.demo-data/run.XXXXXX")"
  export DEPLOYMENT_ID="introducer-local-${run_dir##*.}"
fi
export DEMO_ADMIN_TOKEN="$(node -e 'process.stdout.write(require("node:crypto").randomBytes(32).toString("hex"))')"
client_port="${DEMO_CLIENT_PORT:-5173}"
coordinator_port="${DEMO_COORDINATOR_PORT:-8787}"
steward_port="${DEMO_STEWARD_PORT:-8790}"
export COORDINATOR_CLIENT_ORIGIN="http://127.0.0.1:$client_port"
export STEWARD_ORIGIN="http://127.0.0.1:$steward_port"
export COORDINATOR_URL="http://127.0.0.1:$coordinator_port"

pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  if [[ "$mode" == --fresh ]]; then rm -rf -- "$run_dir"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ ! -d node_modules ]]; then
  npm ci --ignore-scripts
fi
mkdir -p artifacts
for ext in wasm zkey; do
  if [[ ! -f "artifacts/semaphore-16.$ext" ]]; then
    curl -fsSL "https://snark-artifacts.pse.dev/semaphore/4.13.0/semaphore-16.$ext" -o "artifacts/semaphore-16.$ext"
  fi
done
node build.mjs
DATA_DIR="$run_dir/coordinator" PORT="$coordinator_port" node coordinator/server.mjs & pids+=("$!")
DATA_DIR="$run_dir/stewards" PORT="$steward_port" node stewards/server.mjs & pids+=("$!")
node bootstrap.mjs
PORT="$client_port" PWA_DIST="$PWD/pwa/dist" node pwa/serve.mjs & pids+=("$!")
node bootstrap.mjs --pwa
for pid in "${pids[@]}"; do kill -0 "$pid"; done

cat <<WALKTHROUGH

Introducer is ready

  Member PWA   $COORDINATOR_CLIENT_ORIGIN/
  Steward app  $STEWARD_ORIGIN/
  Coordinator  $COORDINATOR_URL/api/manifest

  1. Generate and confirm a recovery phrase in the Member PWA. Copy its public key.
  2. Register the key with a person reference in the Steward app. When the PWA
     shows “Awaiting seal”, trigger a Coordinator seal and watch inclusion verify.
  3. For an exclusion demo, open escrow with any three steward shares, revoke
     standing, then open the next epoch. An active member renews on the next poll.

Press Ctrl-C to stop all three services.
WALKTHROUGH

while true; do
  for pid in "${pids[@]}"; do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "A demo service exited (PID $pid)." >&2
      exit 1
    fi
  done
  sleep 1
done
