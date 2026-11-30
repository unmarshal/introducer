set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Event safety, recovery, reachability and mutation checks.
models:
    bash ./run.sh

lint:
    nixfmt --check flake.nix
    shellcheck run.sh
    python3 -m py_compile specs/check_event.py

check: lint models
