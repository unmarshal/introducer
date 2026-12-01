# Push relay wire profile v1 (proposal)

One relay database per deployment. Pin the relay origin, PWA origin, approved
Semaphore verifier/roots, and `(vapid_kid, applicationServerKey)` in independent
deployment configuration. The relay gets no phrase, commitment, category
preferences, member identifier, or message body. Full sync stays on its
existing transport.

## Client API

HTTPS, exact PWA origin for browser CORS, `credentials: "omit"`, no cookies
or query parameters, and `Cache-Control: no-store`. CORS is not admission
control. Use UTF-8 JSON, max 8 KiB per request; reject duplicate or unknown
keys. Binary strings below are RFC 4648 unpadded canonical base64url. Times
are integer Unix seconds unless noted. `expires_at` is an exclusive limit.

### `POST /push/subscribe`

`Content-Type: application/json`. Two objects at the top level, `registration`
and `authorization`. The following is the shape (encoded values elided):

```json
{
  "registration": {
    "mode": "target",
    "subscription": {
      "endpoint": "https://web.push.apple.com/example-token",
      "keys": {"p256dh": "<65 bytes>", "auth": "<16 bytes>"},
      "expirationTime": null
    },
    "vapid_kid": "2026-12",
    "management_token": "<32 random bytes>",
    "tag": "<32 bytes>",
    "not_after": 1796779200
  },
  "authorization": {
    "day": 20788,
    "slot": 0,
    "proof": {
      "merkleTreeDepth": 16,
      "merkleTreeRoot": "<decimal field element>",
      "nullifier": "<decimal field element>",
      "message": "<decimal uint256>",
      "scope": "<decimal uint256>",
      "points": ["<decimal>", "<decimal>", "<decimal>", "<decimal>",
                 "<decimal>", "<decimal>", "<decimal>", "<decimal>"]
    }
  }
}
```

For Mode A use `"mode":"broadcast"` and omit `tag` and `not_after`. For
Mode B both are required; `not_after` is the desired exclusive cutoff, at
most the request/message deadline by client policy. The relay cannot
independently verify that deadline without joining board state.
`expirationTime` is the browser-reported Unix **milliseconds** or `null`.
Compute `expires_at = min(now + mode_cap, end_of_authorizing_epoch,
floor(expirationTime/1000) if present, not_after if target)`, rejecting an
already expired result. `mode_cap` is 30 days for broadcast and 14 days for
target. A target binding's expiry is immutable.

Validate the endpoint before proof verification: at most 2048 ASCII bytes,
canonical absolute `https` URL with nonempty endpoint path, port 443 only,
no userinfo, fragment, IP literals, whitespace or backslash. Match the host
against an exact configured list under `*.push.apple.com` (start with
`web.push.apple.com`); preserve the provider's canonical path/query. Send
only to those origins, with verified TLS and SNI, no redirects, no
user-controlled proxy, and no egress to nonpublic addresses. Validate
`p256dh` as an uncompressed SEC1 P-256 point (including curve membership),
and accept only active subscription key IDs for new leases.

**Proof inputs.** `day = floor(now/86400)` as measured by the relay. Slots
are `[0,2)` for broadcast and `[0,16)` for target. `JCS` is RFC 8785 canonical
UTF-8 JSON. `H` is SHA-256; the resulting bytes are interpreted big-endian
as unsigned integers before passing them as public `message` and `scope`
to the stock Semaphore v4 prover:

```text
message = H(JCS(["introducer/push/subscribe/v1", deployment, registration]))
scope   = H(JCS([deployment, "push/subscribe/v1", registration.mode, day, slot]))
```

Verify with the pinned depth-16 key, the expected public inputs (Semaphore
v4 internally uses `uint256(Keccak256(uint256_be(input))) >> 8` for message
and scope), and the configured current sealed root or explicitly allowed
previous root within the same epoch/day. Reject root zero; parse canonical
decimal and check proof public inputs and points using the pinned verifier
profile. The relay needs trusted root updates, not the leaf list or
per-client root queries. The endpoint, tag, and management capability are
bound to the proof; do not log them or publish the resulting nullifier.

**Commit.** Recheck root/day/expiry in a `BEGIN IMMEDIATE` transaction;
purge expired state, consume the nullifier, and write the subscription(s)
and spend together. Store `SHA-256(decoded management_token)` and, for
target mode, `lookup = SHA-256(ASCII("introducer/push/tag/v1") || 0x00 ||
decoded tag)`. Do not store raw tags or tokens. Generate a fresh random
16-byte row ID on insertion. A reused endpoint in the same mode must match
the original management hash, `p256dh`, `auth`, and key ID; never overwrite
those values. A fresh broadcast proof can renew that lease; a target proof
can add one new binding. An existing target lookup cannot be overwritten
or extended. Reject endpoint or management-token reuse across modes under
the same transaction. Starting caps: 5,000 active endpoints per mode, eight
live bindings per target endpoint (including spent ones), and 20,000 live
bindings total. Bound proof verification concurrency and total daily
successful writes (e.g., 50,000); use an independent ingress limiter before
verification. Rate counters may be short-lived and aggregate; do not keep
an IP history.

Return `200 {"expires_at":1796779200}` for a committed write or an exact
same-day retry (same `message` and nullifier, after checking the proof and
current policy). The receipt reports the original result even if deleted
later; a retry never restarts a lease. Delete spent nullifiers at the next
UTC day boundary; do not accept earlier-day proofs after cleanup (fail
closed on clock rollback). Error responses are `{"error":"<code>"}`:
`400 invalid`, `403 unauthorized` (including stale proof or mismatch),
`409 conflict` (spent scope with different message, map conflict, or reuse
mismatch), `413 too_large`, `429 limited` (with `Retry-After`), `503 unavailable`.
Conflicts reveal no existing destination; no lookup or list API.

### `DELETE /push/subscribe`

No body. `Authorization: Bearer <management_token>`; hash and delete by
capability, cascading all target bindings in the same transaction. Return
`204` for validly formatted tokens regardless of existence; `400`, `429`
or `503` as above. This removes the entire opt-in for that browser
subscription. It cannot recall a push already submitted to the provider.
The client serializes its subscription operations; on opt-out, stop
registration retries and also unsubscribe in the browser. If a timed-out
registration commits after deletion, its relay row may survive until stale
endpoint cleanup or expiry; the browser unsubscribe prevents future delivery.

## Trigger boundary and dispatch

Mode A uses no external trigger. Fan out once per active broadcast endpoint
on Mondays, 12:00–13:00 UTC, independent of board activity. Claim each row
once in a transaction via `last_digest_at = slot_start`; no catch-up outside
the window. Include only leases live at dispatch; spread sends within
the window under a bounded global rate.

Mode B uses `POST /push/notify-tag` on a private mTLS listener authorized
only for this deployment's committed-write dispatcher. No public route
and no browser CORS. JSON body ≤ 128 bytes:

```json
{"lookup":"<32-byte base64url lookup hash>"}
```

Put `notify: "<lookup>"` on the opted-in board request and corresponding
response envelope, or on an opted-in pair message envelope. Authorization
binds the added field into the full envelope; the server enforces the field
shape but cannot validate that ciphertext is decryptable. A board requester
uses a fresh CSPRNG tag per request and registers it before publishing the
lookup. For pair messages, both endpoints derive the same tag as
`HMAC-SHA-256(pair_shared_secret, JCS(["introducer/push/pair-tag/v1",
deployment, hid, direction, index]))`, where `hid` is the 32-byte
handshake digest encoded as base64url and `direction` is
`"requester-to-responder"` or `"responder-to-requester"` and `index` is
the nonnegative safe-integer sequence in that direction, starting at zero.
The recipient pre-registers upcoming tags; a send before registration can
be missed. This does not replace the existing per-message mailbox tag.

Enqueue the lookup in the coordinator's outbox **in the same transaction**
as admission of the ciphertext; forward after commit, optionally at the
transport's batch boundary. Deduplicate outbox writes by the accepted row;
stop retrying after one hour. The relay never receives the row or its ID.
On valid calls the relay atomically changes an untriggered live binding
to `triggered=1`, setting `send_after` to the next UTC 900-second boundary
only if it precedes expiry. The relay returns `202` with no body whether
matched, expired, already triggered, or unknown; `400`, `403`, `429`, and
`503` are errors. Do not return dispatch details or make a match-dependent
network call in this handler. This removes a direct lookup oracle; it does
not hide timing correlations or prevent a dishonest dispatcher sending fake
triggers.

Run target dispatch within the first 60 seconds of each slot. In a write
transaction coalesce due live bindings for the same endpoint into one
attempt, record `last_alert_slot`, and clear those bindings' `send_after`.
Ignore expired bindings and clear the `send_after` of missed slots. Do not
refund the claim after a crash or ambiguous provider response. Recheck row generation,
lease/binding and remaining TTL immediately before send; deletion after
that check can still race a send. Pending jobs do not survive expiry,
deletion, or a missed dispatch window. A later trigger on the same binding
cannot enqueue a second alert. Provider and relay-wide egress budgets can
drop excess work; manual sync covers lost alerts.

## Provider request and encryption

Use [RFC 8030](https://www.rfc-editor.org/rfc/rfc8030) over TLS with
[VAPID (RFC 8292)](https://www.rfc-editor.org/rfc/rfc8292) and
[RFC 8291](https://www.rfc-editor.org/rfc/rfc8291) `aes128gcm`.
The relay is the application server. Its VAPID private key lives outside
SQLite; give the browser the corresponding 65-byte SEC1 public point
(`0x04 || X || Y`) as `applicationServerKey`. It must match the `k` used
to send for that subscription. VAPID is ES256 (ECDSA P-256/SHA-256) and
separate from the per-message encryption key. Use an operator contact such
as `mailto:push@example.org` as `sub`, the exact endpoint origin as `aud`
(no token path), and Unix-second `exp` no more than 24 hours ahead.
Cache JWTs per `(origin,kid)`; use a 12-hour lifetime, renew about an hour
before expiry and avoid refreshing more than once an hour per Apple.

```http
POST /<opaque-provider-path> HTTP/1.1
Host: web.push.apple.com
Authorization: vapid t=<signed-JWT>, k=<base64url-uncompressed-P-256-point>
TTL: 3600
Urgency: normal
Content-Encoding: aes128gcm
Content-Type: application/octet-stream
Content-Length: 512

<512 bytes of RFC 8291 body>
```

In A use `min(86400, lease_remaining)` for TTL. In B use
`min(3600, longest_remaining_due_binding_lease)` for the still-live bindings
in the claim. Skip if nonpositive. Omit RFC 8030 `Topic`: it is a
provider-visible replacement key, unrelated to application categories, and
must never contain a lookup/tag. Use no delivery receipts. Provider TTL
only bounds provider queueing; it does not clear an already displayed alert.

Use a vetted RFC 8291 implementation with a fresh ephemeral P-256 ECDH
sender key and random 16-byte salt per message **and endpoint**. Derive
record keys from recipient `p256dh`, its 16-byte `auth` secret and RFC
8291/8188 HKDF, then encrypt UTF-8 JSON as one `aes128gcm` record. Pad to
512 bytes total (86-byte encoding header, 16-byte GCM tag, 1-byte final
record delimiter, and up to 409 bytes plaintext before zero padding).
Set `rs` larger than the encrypted record (e.g., 4096). Relay sees the
generic JSON it constructs; the push service receives ciphertext and the
HTTP routing/authorization metadata, not the ECDH receiver private key or
`auth`. Mailbox HPKE keys and ciphertext never cross this boundary.

`201` is accepted by the service, not device delivery. On `410` or an
endpoint-specific `404` (Apple documents `BadPath`), delete by the attempted
row generation and cascade target bindings. Validate routing and pause
bulk deletion on a fleet-wide 404 spike; path-construction bugs look
similar. Authentication/key errors (`403`) and payload errors (`400`,
`413`) need a configuration fix, not subscription deletion. On `429`,
5xx, or network ambiguity, record aggregate counters and back off the
sender (respect `Retry-After`); do not retry an already claimed alert in this
spike. Never log the endpoint, `apns-id` per registration, or key material.

## Display payload and lifecycle

Mode A, before record encryption:

```json
{
  "web_push": 8030,
  "notification": {
    "title": "Introducer",
    "body": "Open to check for updates.",
    "navigate": "https://app.example.org/"
  }
}
```

Mode B:

```json
{
  "web_push": 8030,
  "notification": {
    "title": "Introducer",
    "body": "There may be an update. Open to check.",
    "navigate": "https://app.example.org/"
  }
}
```

Use the same absolute HTTPS, same-origin, in-scope URL for both, without
parameters. Do not add identifiers, links to specific items, counts,
remote images, or `mutable`. `web_push` is a JSON integer discriminator;
the declaration is a WebKit / [Push API](https://www.w3.org/TR/push-api/#declarative-push-message)
format, not an RFC 8030 JSON standard. If testing a badge, use the decimal
string `"1"` as a fixed indicator (`"0"` clears); initial 18.4 reads
`notification.app_badge`, while [later WebKit](https://bugs.webkit.org/show_bug.cgi?id=293457)
reads top-level `app_badge`. This is distinct from the Notifications `badge`
image option. For 16.4–18.3 the worker uses `event.waitUntil()` with
`registration.showNotification()` immediately, with generic local defaults
even on missing or invalid data; `notificationclick` opens or focuses the
fixed URL. Optional `setAppBadge(1)` is separate from display. Sync only
after launching/focusing the PWA.

1. Opt in by gesture and persist the chosen mode, management capability,
   exact registration attempt (until confirmed or superseded), and relay
   expiry in local storage isolated to the install (e.g., IndexedDB).
   Do not back these up with the phrase. Compare `getSubscription()` and
   permission on each foreground launch; treat null `expirationTime` as
   unknown. Use `pushsubscriptionchange` where delivered as a repair hint,
   never as the only repair mechanism.
2. In A renew on a foreground visit within seven days of expiry (or after
   expiry) with a new proof. To recover from a provider-side deletion the
   browser has not noticed, the UI must offer a repair action that replaces
   the browser subscription. In B register only tags for upcoming work,
   never extend an existing slot, and use pull if an old binding expired.
3. If the browser replaces endpoint/keys, the user changes modes, local
   capability is lost, or you rotate VAPID, remove the old relay lease
   using its capability when available and unsubscribe the old browser
   subscription if still active. Create a fresh subscription with the new
   key and capability and register afresh. Keep old VAPID signing keys
   available for existing leases during a planned rollover; new leases use
   the new key. Key compromise may require immediate retirement and missed
   alerts. Do not transfer existing B tags to the new endpoint: use fresh
   tags for future work, and pull for outstanding requests. Rotate with
   the app in foreground; a delivery gap is normal.
4. On opt-out or lost permission clear local opt-in, unsubscribe when
   possible, and delete the relay lease (retry deletion when online).
   Re-enable only through UI. A lost capability or uninstall leaves a
   relay row to expire by TTL or stale-endpoint cleanup. None of these
   paths alters access to the board or mailbox.
