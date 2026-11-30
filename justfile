set shell := ["bash", "-euo", "pipefail", "-c"]

predicates_package := "arkworks-predicates-poc"

# List the available experiments and checks.
default:
    @just --list

# End-to-end hiring demo. Edit the JSON/text fixtures or pass your own paths.
demo attributes="experiments/predicates/demo/attributes.json" policy="experiments/predicates/demo/policy.json" resume="experiments/predicates/demo/resume.txt" position="experiments/predicates/demo/position.json" company="experiments/predicates/demo/company.json":
    cargo run --release --locked -p {{predicates_package}} --example hiring_demo -- "{{attributes}}" "{{policy}}" "{{resume}}" "{{position}}" "{{company}}"

# Show an applicant declining a query whose experience requirement is too high.
demo-no-match:
    just demo experiments/predicates/demo/attributes.json experiments/predicates/demo/no-match.json

# Prove a matching query but withhold consent: neither identity is released.
demo-no-consent:
    cargo run --release --locked -p {{predicates_package}} --example hiring_demo -- experiments/predicates/demo/attributes.json experiments/predicates/demo/policy.json experiments/predicates/demo/resume.txt experiments/predicates/demo/position.json experiments/predicates/demo/company.json --decline

# Run the minimal issuer-certified category proof (prints timings and proof size).
predicates:
    cargo run --release --locked -p {{predicates_package}}

# Check valid proofs, forged credentials, and invalid predicates.
test-predicates:
    cargo test --release --locked -p {{predicates_package}}

# Check current TLA+ models; save snapshots and results in runs/.
models:
    ./run.sh

# Preserve the original hiring/recovery experiments.
models-legacy:
    ./run.sh legacy

# Check Rust formatting/lints, Nix formatting, and the model runner.
lint:
    cargo fmt --all --check
    cargo clippy --locked --workspace --all-targets -- -D warnings
    nixfmt --check flake.nix
    shellcheck run.sh

# Install locked frontend dependencies.
install:
    npm --prefix apps/web ci

# Start the browser prototype locally.
web:
    npm --prefix apps/web run dev

# Type-check and build the static frontend.
check-web:
    npm --prefix apps/web run check
    npm --prefix apps/web test
    npm --prefix apps/web run build

# Browser enrollment/recovery tests (install Chromium once with the command below).
test-web-browser:
    npm --prefix apps/web run test:browser

install-browser:
    cd apps/web && npx playwright install chromium

# Run all checks (run just install first).
check: lint test-predicates models check-web
