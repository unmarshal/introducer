#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v tlc >/dev/null 2>&1; then
  if [[ "${INTRODUCER_NIX:-0}" == 1 ]] || ! command -v nix >/dev/null 2>&1; then
    echo "TLC is required. Enter the development shell with nix develop." >&2
    exit 1
  fi
  exec nix develop -c env INTRODUCER_NIX=1 bash ./run.sh "$@"
fi

mkdir -p runs
run="$(mktemp -d "$PWD/runs/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
cp specs/Hiring.tla specs/Hiring.cfg specs/Recovery.tla specs/Recovery.cfg \
  specs/SPEC.md specs/MODEL.md \
  run.sh flake.nix flake.lock "$run/"
java -version >"$run/java.txt" 2>&1
command -v tlc >"$run/tlc-path.txt"
git rev-parse HEAD >"$run/git-head.txt" 2>/dev/null || true
git status --short >"$run/git-status.txt"

python3 - "$run" <<'PY'
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
base = (out / "Hiring.cfg").read_text()
(out / "shared-company.cfg").write_text(
    base.replace("Applicants = {a1}", "Applicants = {a1, a2}")
        .replace("Attempts = {s1, s2}", "Attempts = {s1}"))
(out / "shared-applicant.cfg").write_text(
    base.replace("Companies = {c1}", "Companies = {c1, c2}")
        .replace("Attempts = {s1, s2}", "Attempts = {s1}"))
safety = base.split("\nPROPERTIES\n")[0]
for name in ("NoReleaseAfterRevocation", "NoCommittedClosedPending",
             "NeverUseContact", "NeverBudgetBlocked"):
    (out / f"{name}.cfg").write_text(safety + f"\nINVARIANT {name}\n")
recovery = (out / "Recovery.cfg").read_text()
recovery_safety = recovery.split("\\* LIVENESS:")[0].replace(
    "SPECIFICATION RecoverySpec", "SPECIFICATION RecoverySafetySpec")
(out / "RecoverySafety.cfg").write_text(recovery_safety)
for name in ("NeverLoseVolatileCommit", "NeverCrashInDeliveryWindow",
             "NeverRetryDelivery", "NeverCrashBetweenReleases"):
    (out / f"{name}.cfg").write_text(
        recovery_safety + f"\nINVARIANT {name}\n")
PY

check() {
  local name="$1" expected="${2:-}" module="${3:-Hiring}" code=0
  echo "Checking $name..."
  JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Xmx${TLC_HEAP:-2g}" \
    tlc -workers "${TLC_WORKERS:-1}" \
    -metadir "$run/states-$name" \
    -config "$run/$name.cfg" "$run/$module.tla" \
    >"$run/$name.log" 2>&1 || code=$?
  if [[ -n "$expected" ]]; then
    if [[ "$code" -eq 12 ]] &&
       grep -Fq "Invariant $expected is violated." "$run/$name.log"; then
      echo "PASS $name (expected counterexample)" | tee -a "$run/summary.txt"
      return
    fi
  elif [[ "$code" -eq 0 ]] &&
       grep -Fq "Model checking completed. No error has been found." "$run/$name.log"; then
    echo "PASS $name" | tee -a "$run/summary.txt"
    return
  fi
  echo "FAIL $name (exit $code); see $run/$name.log" | tee -a "$run/summary.txt"
  tail -n 40 "$run/$name.log"
  return 1
}

echo "Results: $run"
check Hiring
check shared-company
check shared-applicant
for witness in NoReleaseAfterRevocation NoCommittedClosedPending NeverUseContact NeverBudgetBlocked; do
  check "$witness" "$witness"
done
check RecoverySafety "" Recovery
check Recovery "" Recovery
for witness in NeverLoseVolatileCommit NeverCrashInDeliveryWindow NeverRetryDelivery NeverCrashBetweenReleases; do
  check "$witness" "$witness" Recovery
done
echo "All checks passed. Results: $run"
