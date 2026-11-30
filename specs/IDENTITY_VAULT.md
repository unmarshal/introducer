# Browser identity vault v1 (prototype)

## Implemented milestone

Generate an independent signing key in the browser, confirm a written recovery
phrase, export an encrypted backup, and restore the same key/fingerprint in a
fresh browser context. This is key custody, not admission or membership issuance.

The prototype has no network API, invitation redemption, persistent browser key
store, passkey integration or server backup. A refresh requires restoring from
the phrase AND downloaded backup. The phrase alone does not derive the signing key.

The target enrollment protocol instead requires a durable protected server backup
before admission and makes file download optional. That storage/issuer integration
is modeled but not implemented. See `ENROLLMENT_PROTOCOL.md` and `MODEL.md`.

## Keys and formats

- Signing: Web Crypto ECDSA P-256 / SHA-256. SPKI public-key encoding and PKCS#8
  private-key encoding; restored/runtime signing handles are non-extractable.
  This is separate from the Ed25519 aliases used in the Rust hiring experiment.
  A future Rust issuer must explicitly support this algorithm when verifying
  enrollment possession proofs.
- Recovery: 128 random bits from `crypto.getRandomValues`, encoded as 12 English
  BIP-39 words using `@scure/bip39`. Validate checksum and decode the original
  entropy on restoration. This is NOT the BIP-39 wallet-seed derivation.
  Clipboard output numbers the words; restoration strips `1.` / `1)` style
  prefixes and normalizes whitespace/case before checksum validation.
- Wrapping: HKDF-SHA256 over that high-entropy recovery secret, a random 32-byte
  salt, and UTF-8 JSON `["introducer-vault-wrap",1,deploymentId]` as info.
  The resulting AES-256-GCM key encrypts the vault with a random 12-byte nonce
  and a 128-bit authentication tag. This derivation is for generated secrets,
  not user-chosen passwords.
- Fingerprint: lowercase hex SHA-256 of UTF-8 JSON
  `["introducer-membership-key",1,deploymentId,base64SpkiPublicKey]`.
  A fingerprint is not proof of membership and must not become a public hiring
  alias.

The JSON envelope contains `format`, `version`, `deploymentId`, `algorithm`,
`salt`, `nonce` and `ciphertext`. Binary values use standard padded base64.
AES-GCM authenticates the JSON header in that exact order, excluding ciphertext.
The authenticated plaintext includes version, deployment ID, key algorithm and
both encoded keys. Restoration verifies that the pair can sign/verify together.

Reject unknown versions/algorithms, malformed encodings and backups over 16 KiB.
Deployment mismatches are rejected before decryption; relabeling a backup fails
authentication. Each creation generates independent keys, even in one community.

## Secret lifecycle

Phrase and raw keys exist transiently during creation/recovery. Nothing is written
to localStorage, sessionStorage, URLs, telemetry or the console. The user explicitly
downloads encrypted ciphertext. Confirmation and recovery inputs are cleared on
completion/cancellation; closing the identity drops the runtime key reference.

Byte buffers are cleared where feasible. JavaScript strings, GC and browser/OS
memory behavior prevent guaranteed erasure. Non-extractable handles do not protect
against malicious code using the key while unlocked. Frontend delivery remains
a trust boundary.

## Deployment configuration

`VITE_DEPLOYMENT_ID` is public, stable and unique per community; choose it before
enrollment. `VITE_COMMUNITY_NAME` is display-only. The fallback
`introducer:local-prototype:v1` is explicitly for development, not production.
Changing deployment ID makes old backups fail the expected-community check.

## Verification and remaining work

Unit tests cover key possession after restoration, wrong valid phrases, invalid
phrases, deployment mismatch/relabeling, modified ciphertext/nonce/salt, malformed
backups and independent key generation. Playwright exercises confirmation and
download/restoration in a fresh Chromium context, with desktop and mobile viewports.
These do not substitute for testing real iOS Safari/Android devices.

Next: daily unlocking, server-held encrypted backup, authoritative invitation
redemption and a versioned Rust issuer protocol. Later community merging must be
an explicit migration/reissuance flow, not silent replacement of deployment IDs.
