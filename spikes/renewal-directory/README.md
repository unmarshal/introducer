# Renewal directory spike

Renew into a new membership tree each quarter. A running client with local access to its phrase-derived secrets fetches and redeems a blind token without a quarterly prompt. A restored client needs the original 12 words and the authenticated deployment policy. A device that misses the renewal window needs another enrollment path. [Epoch membership](../epochs/README.md), [Event enrollment](../../specs/EVENT.md)

## Three-way separation

| Role | State and authority |
|---|---|
| Onboarding and steward escrow | Authenticate the person and authorize one standing record. Store `person_ref -> pseudonym_id` offline or encrypted for a 3-of-5 steward threshold. Generate `pseudonym_id` from 16 random bytes, enforce uniqueness and resample on collision. Access this mapping only to onboard or expel. Expulsion sends an authenticated standing update for the pseudonym. |
| Standing directory | Separate HTTPS origin and database from the coordinator. Store `(pseudonym_id, auth_pubkey, standing)`, a unique `auth_pubkey` index, and the issuance ledger `(pseudonym_id, epoch, blinded_msg_hash, blind_sig)`. Keep zero PII, email hashes, membership commitments, or board/mailbox activity. Hold the dedicated epoch renewal signing keys. |
| Coordinator | Verify fresh `(epoch, token_msg, token_sig, C_e)` redemptions with the manifest-pinned `PK_epoch_e`. Atomically insert a spent tombstone for `(epoch, H(token_msg))` and put `C_e` in that epoch's pending pool. Shuffled Append seals publish leaves and counts. The coordinator receives no directory key, pseudonym or blinded request. |

Escrowing the pseudonym is strictly safer for stored membership-link exposure than Option 2's `person_ref -> C`. Opening Option 2 directly names a leaf. Opening this escrow, even with the entire directory, names an issuance account and its blinded requests. The blind transcript supplies no cryptographic join to `C_e` under the assumptions below. This design trades away selective removal of an existing leaf. [Bad-actor removal, Option 2](../revocation/README.md)

## Phrase-only recovery and blinding

Normalize the 12 English BIP-39 words as in interop v1 and checksum-decode to the 16 bytes of generated entropy. Use HKDF-SHA256 with that entropy as IKM and `salt = SHA256(UTF8("introducer/hkdf/v1"))`. Info is UTF-8 of compact `JSON.stringify`, with the frozen printable ASCII deployment ID `D` and numeric version and epoch. Use epochs in `1..2^53-1` here. Epoch 0 uses the original Event membership label. [Event identity](../../specs/EVENT.md#identity-and-recovery), [Interop profile](../../interop/README.md), [Epoch identity](../epochs/README.md#identity-and-budgets)

| Info array | Output |
|---|---|
| `[D,"directory-auth",1]` | 32-byte Ed25519 seed `auth_sk`. Derive raw 32-byte `auth_pubkey` and recover the same pseudonym via the authenticated directory index. The coordinator never receives this key. |
| `[D,"membership-epoch",1,e]` | 32 bytes as `Uint8Array` into Semaphore Identity 4.14.0. `C_e = Poseidon2(identity.publicKey)`. |
| `[D,"renewal-blind",1,e]` | 112 bytes split into `token_msg = out[0:32]`, `pss_salt = out[32:80]`, and `blind_seed = out[80:112]`. Slices are end-exclusive. |

Use RFC 9474 `RSABSSA-SHA384-PSS-Deterministic`, the profile chosen for payment tokens. Its name selects identity message preparation. This spike separately specifies a deterministic client randomness schedule, so restoring the phrase and pinned epoch key reconstructs the same salt, blind and request. The signed message is the raw 32-byte token preimage. It has at most 128 bits of entropy, inherited from the generated phrase. PSS uses SHA-384, MGF1-SHA384, a 48-byte salt and `emBits = bit_length(n) - 1`. [RFC 9474 §§4–5, 7.3–7.4](https://www.rfc-editor.org/rfc/rfc9474.html), [RFC 8017 §9.1.1](https://www.rfc-editor.org/rfc/rfc8017.html#section-9.1.1), [Payment tokens](../../specs/DESIGN.md#payment)

For the 3072-bit RSA profile, let `k = ceil(bit_length(n)/8) = 384` and `q` be the RSA public exponent. For successive numeric counters from zero through `2^32-1`, derive `k` bytes with HKDF-SHA256 using `blind_seed` as IKM, the same HKDF salt and info `["renewal-blind-r-v1",key_id,counter]`. Clear excess high bits above the modulus bit length. Take the first integer with `0 < r < n` and `gcd(r,n) = 1`. Fail on exhaustion. This samples the units by rejection, with pseudorandom candidates under the HKDF assumption. Keep the seed and `r` client-side.

1. Client encodes PSS to representative `m`, checks `0 < m < n` and `gcd(m,n) = 1`, and sends `b = m*r^q mod n` in exactly `k` bytes.
2. Directory checks the width, `0 < b < n` and `gcd(b,n) = 1`, computes `bs = b^d mod n`, and checks `bs^q mod n = b` before returning its `k` bytes.
3. Client computes `s = bs*r^-1 mod n`, encodes it in `k` bytes and verifies it locally using native RSA-PSS-SHA384 with `saltLength: 48`. The coordinator uses the same verification. Since `s^q = bs^q/r^q = m mod n`, unblinding recovers a standard PSS signature over the original message. [RFC 9474 §§4.2–4.5, 7.1](https://www.rfc-editor.org/rfc/rfc9474.html)

## Wire and commit rules

Use compact UTF-8 JSON arrays, canonical unsigned decimal strings for wire integers and lowercase hex for octets. Let `H` be SHA-256 over raw bytes. Extend the candidate epoch manifest payload to `["epoch-manifest-v2",D,e,"epoch-derived-v1",K2,"RSABSSA-SHA384-PSS-Deterministic",key_id,opens,closes]`. The window is `[opens,closes)` in UTC Unix seconds, with `closes < T`. Set `key_id = hex(H(DER-SPKI(PK_epoch_e)))`. Deliver the RSA SPKI alongside the manifest and check the fingerprint against the authenticated manifest. Use the epochs spike's pinned policy anchor and signed schedule to authenticate the manifest fingerprint before blinding or accepting a redemption. Use the same key for all clients in an epoch (3072 bits, public exponent 65537) and a distinct, dedicated renewal key each epoch. Pin the key for the whole issuance and retry window. [Epoch policy and manifest pins](../epochs/README.md#public-history-and-pins), [RFC 9474 §§6.2, 7.5](https://www.rfc-editor.org/rfc/rfc9474.html)

- **Lookup.** Prove control by signing `["renewal-lookup-v1",D,auth_pubkey,nonce]` with pure Ed25519. The directory supplies a fresh, short-lived, single-use 32-byte challenge. After verification, return `[pseudonym_id,standing]` from the unique key index. Ordinary renewal and restore need no steward lookup.
- **Issue.** Send `[request,auth_sig]`, where `request = ["renewal-issue-v1",D,e,key_id,pseudonym_id,blinded_msg]`. Sign the exact canonical request bytes with pure Ed25519. Verify under the registered key, enforce schedule and active standing, and serialize those checks with issuance and revocation. For a unique `(pseudonym_id,e)`, return the saved `blind_sig` on an exact digest match and reject a different digest. Otherwise commit the new digest and signature before replying. A lost reply leaves the slot consumed. The exact signed request can be replayed within the window and only retrieves the same blind signature for an active account.
- **Redeem.** Send `[e,token_msg,token_sig,C_e]` without directory authentication. The token is a bearer credential for one leaf. Possession permits redemption with any valid commitment. Reject malformed encodings and unknown epochs up front. Require exactly 32 message bytes, `k` signature bytes and canonical `0 < C_e < BN254_scalar_modulus`. For structurally valid requests, evaluate the ordered outcomes below in one serialized transaction. [EVENT redemption](../../specs/EVENT.md#redemption-ordered-first-match-result)

| Priority | Predicate | Result and write |
|---|---|---|
| 1 | Exact `(H(token_msg), C_e)` pending | `accepted`, no write even after expiry |
| 2 | `C_e` pending under another token or sealed | `already-enrolled`, no write |
| 3 | `H(token_msg)` already spent | `used`, no write |
| 4 | Window closed or PSS verification fails under `PK_epoch_e` | `invalid`, no write |
| 5 | Otherwise | `accepted`, insert spend and pending pair atomically |

Scope spent, pending and leaf uniqueness by epoch. At seal commit, take the whole pending set, shuffle the leaves, append them to the LeanIMT and Append history, and delete the pending pairings atomically. Retain spent tombstones through the retry window. Publish only after commit. The client verifies history and inclusion against its authenticated checkpoint before treating the renewal as final. [EVENT sealing and history](../../specs/EVENT.md#sealing-and-durability)

## Threat model

For one well-formed pinned RSA key, exponentiation by `q` permutes `Z*_n`. Any valid transcript `(b,bs)` and redeemed signature `s` on a unit representative `m` admit the candidate `r' = bs/s mod n`. It satisfies `m*(r')^q = b mod n` for every pairing. Knowing `d` supplies no extra pairing test. The spike checks both matchings of two real issuances and redemptions. Uniform independent blinds make the pairings indistinguishable in that algebraic model. For phrase-derived blinds, this relies on secret, randomly generated entropy and HKDF's pseudorandomness across the separated contexts. The Ed25519 public key, commitment and eventual token preimage provide ways to test guessed entropy. Phrase or trusted-client compromise links all those outputs directly. The algebra check establishes transcript compatibility, while RFC 9474 discusses the additional assumptions for identity preparation and maliciously generated keys. [RFC 9474 §§7–7.5](https://www.rfc-editor.org/rfc/rfc9474.html)

| Compromise | Exposure and control |
|---|---|
| Directory only | Learns stable pseudonyms, public auth keys, standing, and who requested renewal in each epoch. Can deny, alter standing or mint with compromised epoch keys. Stored signatures are blinded. It cannot reconstruct a holder's token or leaf from those records under the derivation assumptions. |
| Coordinator only | Learns token-to-leaf pairs at redemption, pending leaves and public sealed history. Can record metadata, delay or deny admission and operate its existing operator mint authority. Has no directory lookup key or renewal signing key. |
| Escrow only | If opened, exposes person-to-pseudonym bindings. With threshold custody, fewer than three shares cannot open them under the chosen scheme. This spike does not implement threshold custody. |
| Escrow + directory | Identifies people, standings and issuance histories. There is still no transcript-to-leaf join from the stored fields. |
| Directory + coordinator | Can pool issuance and redemption metadata, restrict issuance to a singleton and correlate successful redemptions. Same-key RSA transcripts alone still admit both pairings. If they also control trusted client code, they can directly collect each binding. |

**Timing and IP.** Separate fetch from redeem with randomized delay independent of the issuance timestamp at cohort scale, relay redemption so the coordinator does not see the client's fetch IP, and shuffle Append batches. Avoid shared cookies, analytics and access logs. A shared IP, tight timing, a sparse cohort, selective issuance, or an observer who can correlate both sides of a relay can recover associations. Shuffling hides within-batch ordering from the public. It leaves directly observed redemption order available to the coordinator.

**Revocation race.** Open successor issuance and redemption 1–2 weeks before cutover `T`. Close fresh issuance and redemption at a published `R < T`, leaving time for a final seal before activation. Serialize cutoff and standing checks at commit. Revocation before issuance blocks it, and a revoked account cannot retrieve a lost reply through the directory. A member who fetched a blind signature before revocation can unblind offline and redeem before `R`. The protocol cannot selectively cancel that token or remove its sealed leaf from the successor. A tight window bounds the issuance race, while an admitted credential can retain access for the successor quarter. The next epoch denies fresh issue for that pseudonym.

**Rogue minting.** A directory signing-key holder can bypass its ledger and issue extra valid tokens. When redeemed and sealed, those leaves are visible in the public coordinator member count. Publish renewal mint counts at batch granularity alongside Append accounting. As with EVENT operator minting, the count exposes growth and cannot prove which mints were legitimate. Unused rogue tokens leave no membership trace. An honest directory enforces one issuance per slot. One-more unforgeability of the blind-signature profile addresses clients, and assumes a signer that actually limits its signing operations. [EVENT trust and accounting](../../specs/EVENT.md#public-membership-log-and-verification), [RFC 9474 §7](https://www.rfc-editor.org/rfc/rfc9474.html#section-7)

## Executable evidence

Run from the repository root with the existing interop install. Node v24.22.2 exited **0**.

```sh
node spikes/renewal-directory/check.mjs
```

```text
Phrase restore passed: auth lookup and byte-identical token, salt, blind, request and retry response
Directory authorization passed: wrong key, wrong epoch and a second blind rejected
Standing and epoch isolation passed: pre-issue revocation and revoked retries blocked, next epoch uses its own key and slot
Native RSA-PSS-SHA384 passed: 48-byte salt, modified message/signature and wrong key or salt length rejected
Blind transcript check passed: both matchings satisfy the RSA equations
Coordinator passed: ordered redemption, atomic mock spend, post-issue revocation race and two sealed LeanIMT proofs
```

The fixture uses disposable keys and variable-time BigInt RSA arithmetic. Its mocks cover synchronous state changes, the directory's internal key lookup, and per-epoch key routing. Manifest verification, the lookup challenge exchange and durable commit semantics are specified above and outside the fixture. A deployed signer needs a side-channel-resistant private operation with the RFC's fault check. [RFC 9474 §7.1](https://www.rfc-editor.org/rfc/rfc9474.html#section-7.1)

```sh
nix develop --command tlc -workers 1 -metadir "$(mktemp -d)" spikes/renewal-directory/RenewalDirectory.tla
```

TLC 2.19 exited **0** in **5 seconds**.

```text
Model checking completed. No error has been found.
664129 states generated, 76608 distinct states found, 0 states left on queue.
The depth of the complete state graph search is 18.
```

The config checks `AtMostOneIssuedPerPseudonym`, `RevokedCannotObtainFreshToken`, `SingleSpendPerToken`, `NoOverAdmission` and `IdempotentRetryPreservesIssuance`. Transition checks enforce authorization at issuance, ledger immutability and cutoff behavior. The model projects onto one successor epoch, with three pseudonyms and separate symbolic commitment and token domains. It explores reply loss, retry, both revocation orders and all pending-batch permutations. Signature validity, hashes and authenticated requests are abstracted. Rejection and state-preserving redemption replies stutter. The crypto check exercises actual key separation across two epochs.

```sh
witness=$(mktemp -d)
cp spikes/renewal-directory/RenewalDirectory.tla spikes/renewal-directory/RenewalDirectory.cfg "$witness/"
printf '\nINVARIANT NeverWitnessScenario\n' >> "$witness/RenewalDirectory.cfg"
nix develop --command tlc -workers 1 -metadir "$(mktemp -d)" \
  -config "$witness/RenewalDirectory.cfg" "$witness/RenewalDirectory.tla"
```

The temporary invariant forbids the target outcome. TLC reached it at **state 12**, exiting **12** as expected in **2 seconds**.

```text
Error: Invariant NeverWitnessScenario is violated.
290526 states generated, 45411 distinct states found, 13362 states left on queue.
The depth of the complete state graph search is 12.
```

1. States 2–4. Alice's issuance commits with no delivered reply. Her exact retry returns the saved signature, then she unblinds it.
2. States 5–6. Bob is revoked, then his renewal attempt is rejected. He has no issuance row.
3. States 7–9. Carol receives a blind signature while active. She is revoked and unblinds the saved response after revocation.
4. States 10–12. Before cutoff, Alice and Carol each spend once on distinct commitments. A whole-pending-set seal leaves two leaves and no pending rows.
