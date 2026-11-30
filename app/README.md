# Local event-enrollment application

This implements the event subset in [EVENT.md](../specs/EVENT.md) and the
[public-history profile](../specs/HISTORY.md). It is a **localhost development
demo**, with a deliberately public Ed25519 fixture key and no real invitations.
The coordinator always binds to `127.0.0.1`. HTTP is used only on loopback,
where browser secure-context cryptography is available.

## Launch and walkthrough

Requirements: Node 24/npm, Rust/Cargo 1.91+, Python 3. Initial builds need registry
access. Dependencies are locked in `package-lock.json` and `coordinator/Cargo.lock`.

From the repository root:

```sh
bash app/demo.sh
```

The command installs locked dependencies, builds the browser and Rust coordinator,
initializes `app/state`, recovers or issues the same `local-demo` batch of three
invitations, prints the trusted manifest fingerprint/card URLs, and serves
`http://127.0.0.1:8787`. Re-running it does not issue a second batch.

1. Open a printed card URL. Its fingerprint/code fragment is removed immediately.
   Click **Verify manifest**; the fingerprint is not taken from the downloaded site.
2. Click **Generate phrase**, save the twelve words, then **I've saved it — hide
   phrase**. Re-enter them and **Confirm / restore identity**. A different valid
   phrase is rejected during confirmation.
3. **Redeem invitation**. `accepted` means pending admission only.
4. In another terminal:
   ```sh
   bash app/operator.sh seal
   ```
   The seal takes the entire pending pool. Click **Verify sealed inclusion**.
   The client replays the signed snapshot, checks the membership cache, and
   persists its checkpoint pin using IndexedDB compare-and-swap.
5. For the displayed-checkpoint check, run:
   ```sh
   bash app/operator.sh snapshot
   ```
   Copy `checkpointId` and the **decoded string value** of `checkpoint` into the
   two optional displayed-checkpoint fields, then verify again.
6. Reload, or open a fresh browser profile. Supply the same trusted fingerprint,
   enter the saved phrase, choose **Confirm / restore identity**, then verify.
   No invitation code or server-held identity backup is needed after sealing.

Close the server with Ctrl-C. The database, operator card files and pins survive
ordinary restarts. Browser storage loss invokes first-use trust/freshness rules.
If storage is unavailable, inclusion can be verified, but the UI explicitly says
that trust/pins were not persisted. Corrupt pins are not silently reset.

## Operator controls and configuration

```sh
bash app/operator.sh mint another-batch 10
bash app/operator.sh seal
bash app/operator.sh snapshot
```

Mint operation IDs are ASCII alphanumerics/hyphens, up to 64 characters.
**Deliver cards only from a successful mint command's output**, which says
`"issuance":"committed"`. A file under `operator/` says
`"prepared-not-proof-of-issuance"`: it can exist after a precommit crash and is not
evidence that the codes were issued. Retry the same ID/count. A mismatching
retry, missing file for a committed operation or modified file is an error;
there is no automatic remint. No recipient list is kept.

For a fresh development instance:

```sh
INTRODUCER_STATE=app/state-other \
INTRODUCER_PORT=8788 \
INTRODUCER_EXPIRY=1893456000 \
bash app/demo.sh
```

Choose your own future UNIX expiry seconds; the example is a fixture value.
Optional creation-time variables:

| Variable | Default / meaning |
|---|---|
| `INTRODUCER_STATE` | `app/state`; coordinator DB plus separate operator directory |
| `INTRODUCER_PORT` | `8787`; demo launcher port |
| `INTRODUCER_EXPIRY` | One hour after first initialization; shared invitation expiry |
| `INTRODUCER_SEAL_DEADLINE` | Expiry + one hour; final seal operational deadline |
| `INTRODUCER_RETRY_UNTIL` | Expiry + one day; minimum tombstone retention |
| `INTRODUCER_ISSUANCE_BUDGET` | 5,000 cumulative invitations, maximum 5,000 |

Ordering must be expiry ≤ seal deadline ≤ retry-until. Configuration is immutable
once initialized; explicit mismatching configuration is rejected. A normal
restart prints the existing configuration. Use a fresh state directory for new
deadlines. This version **retains tombstones indefinitely**; it does not implement
garbage collection. Deadline completion is an operator obligation, not a scheduler:
run a final seal after expiry, by the configured deadline. Recovery sealing remains
available afterward. Earlier manual seals are permitted.

## Implemented boundaries

- Rust owns SQLite and all invitation/admission/sealing transactions. Each write
  uses `BEGIN IMMEDIATE`, WAL and `synchronous=FULL`; lock eligibility checks and
  durable mutation share one serialized transaction.
- Operator files contain card secrets with private filesystem permissions,
  fsynced and renamed before issuance. The coordinator DB contains only code
  digests, expiry/status, pending pairs, members, log and issuance idempotency data.
- Codes are canonical 32-character lowercase hex (128 random bits).
  `H(code) = SHA256(UTF8(JSON.stringify(["introducer-invitation-v1",code])))`.
  `POST /api/redeem` accepts `{code,commitment}`; `/api/cancel` accepts `{code}`.
  The commitment is a canonical decimal string. Malformed requests return 400;
  operational failures return 503 and the client reports uncertain outcome.
- Operator mint/seal commands are CLI-only. HTTP writes require the exact loopback
  Origin. No access logs or telemetry. The service does not log request bodies.
- All snapshot fields come from one committed SQLite read snapshot. Ed25519
  signing happens after that transaction closes; a crash can be recovered by
  signing the same committed state again.
- The browser uses the same locked identity/tree packages as the reference
  harness. Noble strict Ed25519 plus explicit subgroup checks verifies the
  Rust/dalek signatures; frozen reference snapshots/invalid signatures are also
  exercised in Chromium.
- IndexedDB stores deployment → `{fingerprint,checkpoint}`. Signature checks and
  replay happen outside the transaction; a strict readwrite transaction compares
  the exact expected record before replacement. Concurrent updates retry against
  the current pin, not just a greater length. Phrase/code are not persisted.

## Verification

```sh
bash app/check.sh       # build, coordinator crash tests, Chromium tests
bash interop/check.sh   # reference profiles and required-failure mutations
bash run.sh            # existing 71 TLA+ checks (requires Nix/TLC)
```

`app/check.sh` installs Chromium using Playwright if needed. It exercises actual
process exits before/after transaction commits, HTTP reply loss, cross-process
redemption/seal contention, recoverable issuance, real wall-clock expiry and
capacity. Rust snapshots are verified by the reviewed JavaScript reference.
Chromium exercises the full UI through phrase restoration, both valid/invalid
reference vectors, actual two-tab IndexedDB races, rollback, corrupt storage and
unavailable storage. The successful walkthrough screenshot is in the Playwright
output directory under ignored `app/test-results/browser`.

### Completed acceptance checks

- Coordinator integration: **60 assertions**, including before/after-commit
  process death, HTTP reply loss, concurrent writes, real expiry and issuance recovery.
- Chromium: **10 tests passed**, including complete enrollment/restoration,
  browser/reference differential verification, null/undefined corrupt records,
  actual two-tab pin races and unavailable/unsupported strict persistence.
- One-command launcher smoke test: passed, including absence of the test-only
  page from the normal build.
- Existing interoperability suite: passed (82 history outcomes, 13 required-failure
  mutations, Python hash checks and Rust roots), with 42 identity/tree paths.
- Existing TLA+ suite: **71/71 passed**, local evidence at
  `runs/20261130T054549Z-event-59ps25/summary.txt`.
- Rust Clippy with warnings denied, formatting, shell/Python lint and diff checks:
  passed.
- Opus independently reviewed coordinator transactions/issuance and browser
  cryptography/trust/persistence. Reported blockers were resolved and both reviews
  confirmed no remaining blockers. These are implementation reviews, not audits.

Failpoints use `INTRODUCER_FAILPOINT` with `mint-after-file`,
`mint-before-commit`, `mint-after-commit`, `redeem-before-commit`,
`redeem-after-commit`, `seal-before-commit`, `seal-after-commit`.
They terminate the process without destructors. They test process-crash recovery,
**not power-loss durability or filesystem rollback**. Browser tests verify
transaction behavior and tab/reload persistence, not sudden machine power loss.

## Still required for a real event

Real deployment ID/origin/deadlines and issuance budget; private operator key
generation/storage (replace the public fixture key); HTTPS hosting and an explicit
operator command/authentication boundary; independent fingerprint/checkpoint
distribution; deployment-specific bundle hashes; supported-browser validation;
storage/backup/retention and power-loss testing; issuance/card handling procedures.
No payment, rotation, discovery, introductions or anonymous authorization is added.
