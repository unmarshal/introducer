"""TLC harness only: snapshot mutations, demand exact expected failures."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

out = Path(sys.argv[1])
base = (out / "Enrollment.cfg").read_text()
model = (out / "Enrollment.tla").read_text()
vbase = (out / "LogVerification.cfg").read_text()
vmodel = (out / "LogVerification.tla").read_text()
checks = []

# TLC exit codes: 12 = invariant violated, 13 = action/temporal property
# violated. Anything else (parse error, exception, deadlock, timeout) fails.
EXPECT = {"invariant": (12, "Invariant {} is violated."),
          "action": (13, "Action property {} is violated.")}


def header(config):
    """SPECIFICATION and CONSTANTS only, without checked properties."""
    return config.split("\nINVARIANT")[0] + "\n"


def check(name, module, config, expected=None, kind="invariant",
          require=()):
    (out / f"{name}.cfg").write_text(config)
    checks.append((name, module, expected, kind, require))


check("Safety", "Enrollment", base)
check("Recovery", "Enrollment", base.replace("SafetySpec", "Spec")
      + "\nPROPERTIES AcceptedEventuallySealed SealedEventuallyVerified\n",
      require=("Finished checking temporal properties",))
check("LogVerification", "LogVerification", vbase)

for witness in ("NeverRecover", "NeverCrashPending", "NeverCrashAfterSeal",
                "NeverSecondBatch", "NeverStale"):
    check(witness, "Enrollment", base + f"\nINVARIANT {witness}\n", witness)

# Every redemption-table row and the precedence edges named in EVENT.md.
ROWS = ("R1", "R1x", "R2own", "R2unknown", "R2live", "R2spent", "R2dead",
        "R3", "R3x", "R4unknown", "R4cancelled", "R4expired", "R5")
for label in ROWS:
    name = f"Row{label}"
    (out / f"{name}.tla").write_text(
        f"---- MODULE {name} ----\nEXTENDS Enrollment\n"
        f'Never{label} == row # "{label}"\n====\n')
    check(name, name, base + f"\nINVARIANT Never{label}\n", f"Never{label}")

check("NeverAcceptExtension", "LogVerification",
      vbase + "\nINVARIANT NeverAcceptExtension\n", "NeverAcceptExtension")


def mutation(name, source, edits, prop, kind="invariant", verification=False):
    module = "LogVerification" if verification else "Enrollment"
    changed = source.replace(f"MODULE {module}", f"MODULE {name}")
    for old, new in edits:
        if old == new or changed.count(old) != 1:
            raise ValueError(f"{name}: mutation must match exactly once")
        changed = changed.replace(old, new)
    (out / f"{name}.tla").write_text(changed)
    keyword = "INVARIANT" if kind == "invariant" else "PROPERTY"
    config = header(vbase if verification else base)
    check(name, name, config + f"{keyword} {prop}\n", prop, kind)


ROW1 = 'IF <<i,c>> \\in s.pending THEN "accepted"'
ROW2 = 'ELSE IF Existing(s,c) THEN "already-enrolled"'
ROW3 = 'ELSE IF i \\in s.spent THEN "used"'
ROW4 = 'ELSE IF ~Live(s,i) THEN "invalid"'
LIVE = 'Live(s,i) == i \\in s.issued \\ (s.spent \\cup s.cancelled) /\\ ~s.expired'
GUARD = '/\\ d.pending # {} /\\ Fresh(d,preparing)'

mutation("ReuseCode", model, [(ROW3, ROW3.replace("used", "accepted"))],
         "OneUse")
mutation("DoubleCharge", model,
         [(ROW2, ROW2.replace("already-enrolled", "accepted"))],
         "NoDoubleCharge")
mutation("RetryGeneric", model,
         [(ROW1, ROW1.replace('"accepted"', '"already-enrolled"'))],
         "ResultSemantics", "action")
mutation("ExpiredRetryRejected", model,
         [(ROW1, ROW1.replace("s.pending", "s.pending /\\ ~s.expired"))],
         "ResultSemantics", "action")
mutation("UsedBeforeEnrolled", model,
         [(f"{ROW2}\n  {ROW3}", f"{ROW3}\n  {ROW2}")],
         "ResultSemantics", "action")
mutation("InvalidBeforeUsed", model, [(f"{ROW3}\n  {ROW4}", f"{ROW4}\n  {ROW3}")],
         "ResultSemantics", "action")
mutation("AdmitExpired", model,
         [(LIVE, LIVE.replace(" /\\ ~s.expired", ""))],
         "CommitEligible", "action")
mutation("AdmitCancelled", model,
         [(LIVE, LIVE.replace("(s.spent \\cup s.cancelled)", "s.spent"))],
         "CommitEligible", "action")
mutation("AdmitUnknown", model,
         [(LIVE, LIVE.replace("i \\in s.issued \\ (s.spent \\cup s.cancelled)",
                              "i \\notin s.spent \\cup s.cancelled"))],
         "CommitEligible", "action")
mutation("SplitSeal", model,
         [("!.log = Append(@,Entry(pl,b,Minted(pl))),", "!.log = @,")],
         "AtomicLog")
mutation("RetainPairs", model, [("!.pending = {}]", "!.pending = @]")],
         "PairErasure")
mutation("ForgetPendingOnCrash", model,
         [("/\\ UNCHANGED <<d,recovered,pin,confirmed,audit,rx,row>>",
           "/\\ d' = [d EXCEPT !.pending = {}]\n"
           "  /\\ UNCHANGED <<recovered,pin,confirmed,audit,rx,row>>")],
         "Conservation")
mutation("SealStaleBatch", model,
         [(GUARD, "/\\ d.pending # {} /\\ preparing.h = Len(d.log)")],
         "Conservation")
mutation("SealStaleHead", model,
         [(GUARD, "/\\ d.pending # {} /\\ Elems(preparing.b) = Pending(d)")],
         "AtomicLog")
mutation("SubsetSeal", model,
         [(GUARD, "/\\ d.pending # {} /\\ preparing.h = Len(d.log)\n"
                  "  /\\ Elems(preparing.b) \\subseteq Pending(d)"),
          ("!.pending = {}]", "!.pending = {p \\in @ : p[2] \\notin Elems(b)}]")],
         "SealTakesAll", "action")
mutation("TrustRoot", vmodel,
         [("accepted' = (Valid(v) /\\ Prefix(Good2,v))",
           "accepted' = Prefix(Good2,v)")],
         "RejectTampering", verification=True)
mutation("IgnorePin", vmodel,
         [("accepted' = (Valid(v) /\\ Prefix(Good2,v))",
           "accepted' = Valid(v)")],
         "RejectTampering", verification=True)

# Digest the exact inputs, including generated mutant sources/configurations.
(out / "sha256.txt").write_text("".join(
    f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
    for p in sorted(out.iterdir()) if p.is_file()))
print(f"Results: {out}", flush=True)
env = dict(os.environ)
env["JAVA_TOOL_OPTIONS"] = (
    env.get("JAVA_TOOL_OPTIONS", "") + " -Xmx" + env.get("TLC_HEAP", "2g"))
timeout = int(env.get("TLC_TIMEOUT", "3600"))
for name, module, expected, kind, require in checks:
    print(f"Checking {name}...", flush=True)
    logfile = out / f"{name}.log"
    with logfile.open("w") as log:
        try:
            code = subprocess.run(
                ["tlc", "-workers", env.get("TLC_WORKERS", "1"),
                 "-metadir", str(out / f"states-{name}"),
                 "-config", str(out / f"{name}.cfg"),
                 str(out / f"{module}.tla")],
                stdout=log, stderr=subprocess.STDOUT, env=env, check=False,
                timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            code = None
    text = logfile.read_text()
    if expected:
        want_code, message = EXPECT[kind]
        ok = code == want_code and message.format(expected) in text
    else:
        ok = (code == 0 and
              "Model checking completed. No error has been found." in text)
    ok = ok and all(r in text for r in require)
    line = f"{'PASS' if ok else 'FAIL'} {name}"
    if expected:
        line += f" (expected {kind} {expected})"
    with (out / "summary.txt").open("a") as summary:
        summary.write(line + "\n")
    print(line, flush=True)
    if not ok:
        print(f"exit={code}\n" + text[-10000:])
        sys.exit(1)
print(f"All {len(checks)} checks passed.", flush=True)
