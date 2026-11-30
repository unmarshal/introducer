set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Event safety, recovery, reachability and mutation checks.
models:
    bash ./run.sh

# Locked identity/tree and signed public-history vectors.
interop:
    bash interop/check.sh

# Local application process-crash and real Chromium integration tests.
app-check:
    bash app/check.sh

demo:
    bash app/demo.sh

lint:
    nixfmt --check flake.nix
    shellcheck run.sh interop/check.sh app/check.sh app/demo.sh app/operator.sh
    python3 -m py_compile specs/check_event.py interop/check_hkdf.py interop/check_history.py app/tests/coordinator.py app/tests/demo_smoke.py

check: lint models
