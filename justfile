set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Event safety, recovery, reachability and mutation checks.
models:
    bash ./run.sh

# Locked identity/tree and signed public-history vectors.
interop:
    bash interop/check.sh

lint:
    nixfmt --check flake.nix
    shellcheck run.sh interop/check.sh
    python3 -m py_compile specs/check_event.py interop/check_hkdf.py interop/check_history.py

check: lint models
