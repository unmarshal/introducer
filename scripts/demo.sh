#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
umask 077

case "${1:---fresh}" in
  --fresh|--reuse) mode="${1:---fresh}" ;;
  *) echo 'Usage: bash scripts/demo.sh [--fresh|--reuse]' >&2; exit 2 ;;
esac
if [[ "$#" -gt 1 ]]; then
  echo 'Usage: bash scripts/demo.sh [--fresh|--reuse]' >&2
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
node scripts/build.mjs
coordinator_bin="${PROXENY_COORDINATOR_BIN:-target/debug/proxeny-coordinator}"
if [[ -z "${PROXENY_COORDINATOR_BIN:-}" ]]; then
  cargo build --locked -p proxeny-coordinator
fi
steward_pubkey="$(node stewards/admin-key.mjs "$run_dir/stewards")"
"$coordinator_bin" serve \
  --data-dir "$run_dir/coordinator" --deployment "$DEPLOYMENT_ID" \
  --client-origin "$COORDINATOR_CLIENT_ORIGIN" --steward-origin "$STEWARD_ORIGIN" \
  --steward-pubkey "$steward_pubkey" --bind "127.0.0.1:$coordinator_port" & pids+=("$!")
DATA_DIR="$run_dir/stewards" PORT="$steward_port" node stewards/server.mjs & pids+=("$!")
DATA_DIR="$run_dir/stewards" DEMO_ADMIN_PHRASE_FILE="$run_dir/admin-phrase.txt" node scripts/bootstrap.mjs
PORT="$client_port" PWA_DIST="$PWD/pwa/dist" node pwa/serve.mjs & pids+=("$!")
node scripts/bootstrap.mjs --pwa
for pid in "${pids[@]}"; do kill -0 "$pid"; done
admin_phrase="$(cat "$run_dir/admin-phrase.txt")"

cat <<WALKTHROUGH

Proxeny is ready

  Member PWA    $COORDINATOR_CLIENT_ORIGIN/
  Directory API $STEWARD_ORIGIN/api/health
  Coordinator   $COORDINATOR_URL/v1/manifest
  Admin phrase  $admin_phrase

  1. Open the Member PWA and unlock with the Admin phrase above to access the Admin tab.
  2. Mint bearer invite links/QR cards or register a member's public key in the Admin tab,
     then trigger a Coordinator seal and watch inclusion verify.
  3. For an exclusion demo, open escrow with any three steward shares in the Admin tab,
     revoke standing, and open the next epoch. An active member renews on the next poll.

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
