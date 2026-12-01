# Open Issues from Deep Review (2026-11-30)

Fixed during review:
- Fork suppression across pin and displayed checkpoints (`interop/history.mjs`, `app/web/history.js`)
- Non-monotonic wall-clock expiry and panicking clock lookup (`app/coordinator/src/main.rs`)
- Replaced single-threaded `tiny_http` with `tokio` + `hyper` 1.x (concurrent connections capped via `Semaphore`, `header_read_timeout`, body read timeout returning `408`, per-connection deadline, strict single-`Origin` validation, and snapshot caching; closed [#1](https://github.com/unmarshal/introducer/issues/1))

Remaining items are tracked as GitHub issues on `unmarshal/introducer`:

| Issue | Severity | Summary |
|---|---|---|
| [#2](https://github.com/unmarshal/introducer/issues/2) | Low | `trust()` hashes manifest input before enforcing type and 4 KiB resource guard (`app/web/history.js`, `interop/history.mjs`) |
| [#3](https://github.com/unmarshal/introducer/issues/3) | Low | `seal()` does not force `PRAGMA wal_checkpoint(TRUNCATE)` after deleting `pending` (`app/coordinator/src/main.rs`) |
| [#4](https://github.com/unmarshal/introducer/issues/4) | Low | Per-node `Poseidon::new_circom(2)` instantiation and redundant full-tree rebuilds on `mint` inside SQLite write lock (`app/coordinator/src/main.rs`) |
| [#5](https://github.com/unmarshal/introducer/issues/5) | Low | Standalone `checkpoint()` omits `root == "0"` and `minted > 0` invariants when `n > 0` and `members == 0` (`app/web/history.js`, `interop/history.mjs`) |
| [#6](https://github.com/unmarshal/introducer/issues/6) | Low | Browser client UX, `poseidon-lite/poseidon2` bundle size (~600 KB), redundant replay in `trust`, `derive()` secure-context guard, explicit CAS field comparison |
| [#7](https://github.com/unmarshal/introducer/issues/7) | Low | `mint()` stale `.tmp` file permissions and `verifyPath` internal field-range guard |
| [#8](https://github.com/unmarshal/introducer/issues/8) | Future (`DESIGN.md`) | `@zk-kit/eddsa-poseidon@1.0.4` `verifySignature` omits `S >= 0` and prime-order subgroup checks on `publicKey` |
