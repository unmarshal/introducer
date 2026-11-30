#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-current}" in
  current|legacy) ;;
  *) echo "usage: ./run.sh [current|legacy]" >&2; exit 2 ;;
esac

if ! command -v tlc >/dev/null 2>&1; then
  if [[ "${INTRODUCER_NIX:-0}" == 1 ]] || ! command -v nix >/dev/null 2>&1; then
    echo "TLC is required. Enter the development shell with nix develop." >&2
    exit 1
  fi
  exec nix develop -c env INTRODUCER_NIX=1 bash ./run.sh "$@"
fi

mkdir -p runs
run="$(mktemp -d "$PWD/runs/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
cp specs/*.tla specs/*.cfg specs/*.md \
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
enrollment = (out / "Enrollment.cfg").read_text()
enrollment_safety = enrollment.split("\nPROPERTIES")[0].replace(
    "SPECIFICATION Spec", "SPECIFICATION SafetySpec")
(out / "EnrollmentSafety.cfg").write_text(enrollment_safety)
rotation = enrollment.replace('Ops = {"e1", "e2"}', 'Ops = {"e1", "r1", "r2"}')
(out / "Rotation.cfg").write_text(rotation)
rotation_safety = rotation.split("\nPROPERTIES")[0].replace(
    "SPECIFICATION Spec", "SPECIFICATION SafetySpec")
(out / "RotationSafety.cfg").write_text(rotation_safety)
for name, config in (("NeverAdmit", enrollment_safety),
                     ("NeverLoseReply", enrollment_safety),
                     ("NeverRotate", rotation_safety),
                     ("NeverDelete", rotation_safety)):
    (out / f"{name}.cfg").write_text(config + f"\nINVARIANT {name}\n")
intro = (out / "Introductions.cfg").read_text()
intro_safety = intro.split("\nPROPERTIES")[0].replace(
    "SPECIFICATION Spec", "SPECIFICATION SafetySpec")
(out / "IntroductionsSafety.cfg").write_text(intro_safety)
request_limit = intro_safety.replace('Requests = {"q"}', 'Requests = {"q", "q2"}')
(out / "RequestLimit.cfg").write_text(request_limit)
for name in ("NeverReveal", "NeverCloseCommitted"):
    (out / f"{name}.cfg").write_text(intro_safety + f"\nINVARIANT {name}\n")
# Mutation checks must fail a real safety invariant, not just find a happy path.
broken = (out / "Enrollment.tla").read_text().replace(
    "MODULE Enrollment", "MODULE BrokenAdmission").replace(
    "issued \\ (spent \\cup cancelled)", "issued \\ cancelled")
(out / "BrokenAdmission.tla").write_text(broken)
(out / "BrokenAdmission.cfg").write_text(enrollment_safety)
broken = (out / "Introductions.tla").read_text().replace(
    "MODULE Introductions", "MODULE BrokenConsent").replace(
    "<<h,p>> \\in consent \\cap packages", "<<h,p>> \\in packages")
(out / "BrokenConsent.tla").write_text(broken)
(out / "BrokenConsent.cfg").write_text(intro_safety)
broken = (out / "Introductions.tla").read_text().replace(
    "MODULE Introductions", "MODULE BrokenRateLimit").replace(
    '/\\ <<p,k>> \\notin nullifiers', '/\\ TRUE')
(out / "BrokenRateLimit.tla").write_text(broken)
(out / "BrokenRateLimit.cfg").write_text(request_limit)
vault = (out / "Vault.cfg").read_text()
vault_safety = vault.split("\nPROPERTIES")[0].replace(
    "SPECIFICATION Spec", "SPECIFICATION SafetySpec")
(out / "VaultSafety.cfg").write_text(vault_safety)
for name in ("NeverConflict", "NeverReconcile"):
    (out / f"{name}.cfg").write_text(vault_safety + f"\nINVARIANT {name}\n")
broken = (out / "Vault.tla").read_text().replace(
    "MODULE Vault", "MODULE BrokenVault").replace(
    '/\\ base[d] = revision', '')
(out / "BrokenVault.tla").write_text(broken)
(out / "BrokenVault.cfg").write_text(vault_safety)
auth = (out / "Authorization.cfg").read_text()
(out / "NeverAccepted.cfg").write_text(auth + "\nINVARIANT NeverAccepted\n")
broken = (out / "Authorization.tla").read_text().replace(
    "MODULE Authorization", "MODULE BrokenAuthorization").replace(
    "/\\ d = Domain(c) /\\ k = Owner(c) /\\ p = Purpose(c)", "/\\ TRUE")
(out / "BrokenAuthorization.tla").write_text(broken)
(out / "BrokenAuthorization.cfg").write_text(auth)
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
if [[ "${1:-current}" != "legacy" ]]; then
  check EnrollmentSafety "" Enrollment
  check Enrollment "" Enrollment
  check RotationSafety "" Enrollment
  check Rotation "" Enrollment
  for witness in NeverAdmit NeverLoseReply NeverRotate NeverDelete; do
    check "$witness" "$witness" Enrollment
  done
  check IntroductionsSafety "" Introductions
  check Introductions "" Introductions
  check RequestLimit "" Introductions
  for witness in NeverReveal NeverCloseCommitted; do
    check "$witness" "$witness" Introductions
  done
  check BrokenAdmission OneAdmission BrokenAdmission
  check BrokenConsent MutualConsent BrokenConsent
  check BrokenRateLimit BoundedRequests BrokenRateLimit
  check VaultSafety "" Vault
  check Vault "" Vault
  check NeverConflict NeverConflict Vault
  check NeverReconcile NeverReconcile Vault
  check BrokenVault DistinctBases BrokenVault
  check Authorization "" Authorization
  check NeverAccepted NeverAccepted Authorization
  check BrokenAuthorization BoundAuthorization BrokenAuthorization
  echo "All current checks passed. Results: $run"
  exit 0
fi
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
