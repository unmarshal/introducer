#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
exec app/coordinator/target/debug/introducer-local "$@"
