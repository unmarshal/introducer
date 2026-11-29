set shell := ["bash", "-euo", "pipefail", "-c"]

predicates_manifest := "poc/predicates/Cargo.toml"

# List the available experiments and checks.
default:
    @just --list

# End-to-end hiring demo. Edit the JSON/text fixtures or pass your own paths.
demo attributes="poc/predicates/demo/attributes.json" policy="poc/predicates/demo/policy.json" resume="poc/predicates/demo/resume.txt" position="poc/predicates/demo/position.json" company="poc/predicates/demo/company.json":
    cargo run --release --locked --manifest-path {{predicates_manifest}} --example hiring_demo -- "{{attributes}}" "{{policy}}" "{{resume}}" "{{position}}" "{{company}}"

# Show an applicant declining a query whose experience requirement is too high.
demo-no-match:
    just demo poc/predicates/demo/attributes.json poc/predicates/demo/no-match.json

# Prove a matching query but withhold consent: neither identity is released.
demo-no-consent:
    cargo run --release --locked --manifest-path {{predicates_manifest}} --example hiring_demo -- poc/predicates/demo/attributes.json poc/predicates/demo/policy.json poc/predicates/demo/resume.txt poc/predicates/demo/position.json poc/predicates/demo/company.json --decline

# Run the minimal Party-certified category proof (prints timings and proof size).
predicates:
    cargo run --release --locked --manifest-path {{predicates_manifest}}

# Check valid proofs, forged credentials, and invalid predicates.
test-predicates:
    cargo test --release --locked --manifest-path {{predicates_manifest}}

# Check all TLA+ protocol/recovery models; save results in runs/.
models:
    ./run.sh

# Check Rust formatting/lints, Nix formatting, and the model runner.
lint:
    cargo fmt --check --manifest-path {{predicates_manifest}}
    cargo clippy --locked --manifest-path {{predicates_manifest}} --all-targets -- -D warnings
    nixfmt --check flake.nix
    shellcheck run.sh

# Run all checks.
check: lint test-predicates models
