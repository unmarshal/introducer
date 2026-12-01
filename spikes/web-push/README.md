# iOS Home Screen Web Push spike

**Recommendation: ship opt-in Mode A first.** Use a fixed weekly digest from a
separate push relay. Consider Mode B for private pair traffic; require an
explicit protocol decision before using it for board responses.

This is a design spike. [DESIGN.md](../../specs/DESIGN.md) specifies full
board/mailbox downloads, local category filtering, request-blind response
rows, pair-derived per-message tags, and pull-only notifications.
[CLIENT_AND_EPOCHS.md](../../specs/CLIENT_AND_EPOCHS.md) proposes split-origin
client custody and global push. The [current coordinator](../../app/coordinator/src/main.rs)
is the localhost enrollment/history demo; it has no board, mailbox, or
notification trigger. The push relay is independent of both the coordinator
and the existing proposed store-and-forward transport relay.

## Modes and observable metadata

**A — global digest.** At a published weekly slot, send the same visible
“Open to check for updates” message to every active opt-in, even on an empty
week. “Broadcast” is application fan-out: one RFC 8030 POST, with independent
encryption, per endpoint. A segment-triggered alternative saves empty-week
alerts but reveals when a new segment exists. Fan-out costs O(subscriptions);
everyone gets alerted regardless of relevance. A tap opens the app for the
normal full sync and local filtering.

**B — targeted alert.** The receiver registers a random secret tag and a
subscription. The application submits a domain-separated hash of that tag
after accepting a corresponding ciphertext. Only the first trigger per
binding can schedule an alert; the relay batches alerts in 15-minute slots.
The payload and destination URL are generic. A lookup value must reach the
writer without giving it the receiver's subscription:

- **Pair mailbox:** derive a separate pseudorandom notification tag from the
  pair secret, using a purpose distinct from the existing mailbox tag; scope
  it to the direction and message index. Put its hash on the ciphertext row
  before applying the usual `post` proof. The coordinator can associate that
  hint with the row, but different hints have no shared thread identifier.
- **Board response:** if opted in, the request publishes one routing hash;
  the responder repeats it on the outer response row, bound by the `respond`
  proof. The coordinator can now join all tagged replies to that request
  (and its category) and count them. Randomness, hashing, and a separate
  push relay do not preserve the request-blind response property. A generic
  alert confirms a write passed admission, not that local trial decryption
  or the inner proof succeeds. A member who knows a public routing hash can
  spend a response slot to cause an early alert. Untagged requests and
  replies retain the existing flow. If hiding the request/category join is
  a hard requirement, use A for board replies and limit B to pair messages.

| Observer | Mode A | Mode B |
|---|---|---|
| Coordinator | No subscription, opt-in list, per-recipient dispatch, or delivery status. Sees ordinary board and mailbox activity and sync traffic; post-digest fetch bursts can suggest opt-in. | Sees accepted rows, their routing hashes and trigger timing. For board replies it sees the exact request/category join. For pair messages, distinct hashes have no cryptographic cross-tag edge here. No subscription, match result, or delivery status. |
| Push relay | Sees endpoint and encryption material, registration/renewal IP and time, proof public inputs and anonymous quota spends, live opt-in count, and provider responses. Sees no activity selectors. This is a list of pseudonymous subscriptions, with no member join in the wire format. | Also sees registered tags/hashes, expiry, trigger timing, and the exact many-tags-to-one-endpoint join. The trigger carries no `C`, category, request ID, or message plaintext. Anyone with the public board, including the relay if it obtains it, can join board hashes to public request/category metadata. |
| Apple push service / other browser push service | Sees endpoint-to-delivery context, sender VAPID key/contact, source network, headers, send size/time, and delivery activity. Synchronized fan-out exposes a campaign and its audience to the service. | Same metadata, but per-endpoint traffic now correlates with reply activity. No tag on the provider wire; equal-size encrypted messages and batching obscure payload and exact timing, not traffic volume or repeated destinations. Apple runs the receiving platform; RFC 8291 protects against the forwarding service, not the recipient's OS or lock-screen observers. |

**Linkability limit:** On iOS 18.4+, the window and root-scoped worker share
one subscription per install; re-registering a new tag does not create a new
endpoint. The relay joins every registration that reuses it, including
non-overlapping registrations it observed. Endpoint hashes or separate SQL
tables do not hide this from the relay. If A and B ever share the endpoint,
the relay can also join the entire targeted history to the broadcast opt-in.
This profile prohibits that reuse; switching modes requires a new
subscription. Rotation reduces direct equality of future endpoints, but the
relay can still correlate IP, timing, and reused routing hashes; Apple may
correlate endpoints on the same device. Extra installs are a UX cost and do
not establish unlinkability from Apple.

**Trust boundary:** Keep the relay's credentials, deployment, and logging
independent. Coordinator–relay collusion or joint access joins B trigger
activity to endpoint history and possibly IP or identifying board text. The
transport relay can also correlate client traffic if operated jointly. A
malicious coordinator can fabricate triggers for hashes it sees; a malicious
push relay can send arbitrary visible notifications to registered endpoints.
An origin serving compromised PWA code can access local secrets and
invalidate the separation. Notification taps carry no tracking token, but
the PWA origin and coordinator can observe normal traffic after a tap.

## Anonymous admission and abuse limits

Use the proposed Semaphore verifier with an independently pinned
deployment/root policy. Bind the proof to the whole registration and use
push-only daily slot scopes, distinct from enrollment and board scopes.
Consume the nullifier atomically with registration; no member, `C`, or
board nullifier is needed. Two broadcast writes or sixteen tag writes per
membership per UTC day are starting budgets, not per-person limits. Fresh
global proofs authorize renewals. A day-bound proof does not revoke a lease
already issued; hard-cap leases at the authorizing epoch's end.

Reject malformed input before proof verification; bound request sizes,
verification concurrency, endpoint/tag counts, ingress and egress rates,
and leases. A strict Apple HTTPS egress allowlist prevents the registration
API from becoming an arbitrary outbound HTTP client. The tag hash on a row
does not authorize registration: the registrant must know its preimage.
Require the original management capability to add bindings to an existing
endpoint; no test push or URL fetch on registration. A subscribed endpoint
is VAPID-bound, but a submitted tuple is not proof of possession. A member
with a stolen full tuple can pre-register it; membership quotas and send caps
bound abuse, with browser unsubscribe/rotation as recovery. Visible
user-confirmed activation could prove receipt, at the cost of an extra alert
and an abuse-sensitive staging path. Proof-of-work can shed load before ZK
verification; on its own it favors GPU fleets and cannot enforce a member
budget. TTLs and caps limit damage but do not prevent slot exhaustion.

## iOS compatibility and delivery

- **16.4+:** HTTPS Home Screen web app launched from its icon (not an iOS
  Safari tab). Use a manifest with `display: "standalone"` or `"fullscreen"`.
  Call `registration.pushManager.subscribe({userVisibleOnly: true,
  applicationServerKey})` directly from a user gesture with an active
  service worker ready. Every `push` must promptly show a notification,
  even when the app is open or the data is malformed. WebKit's imperative
  path has a **30-second** visibility timeout and removes subscriptions in
  the app/origin's subscription set at **three** missed displays. This is
  implementation policy, not guaranteed background runtime or permanent
  permission loss. Do not use failures as a reset mechanism.
- **18.4+:** feature-detect `window.pushManager`; use it with the same opt-in
  flags. Valid immutable Declarative Web Push displays without a worker;
  mutable messages can fall back to the declaration if the worker fails.
  `web_push: 8030`, a nonempty `notification.title` and a valid
  `notification.navigate` are required by the profile. `app_badge` is
  optional and moved from inside `notification` in 18.4 to the top level in
  later WebKit; omit it by default. `silent` controls sound, not visibility.
  No silent wake-to-filter or background-sync dependency in either mode.
- **Both:** standard RFC 8030 HTTPS on `*.push.apple.com` (no Apple Developer
  Program account or native APNs credential). Use the exact uncompressed
  P-256 VAPID public key supplied at subscribe time and RFC 8291 `aes128gcm`
  for delivery. Explicitly clean up stale 410 and invalid-endpoint 404
  responses; distinguish a widespread bad-path regression from individual
  endpoint failures. See [wire details](protocol.md).

Push is best-effort: throttling, permission changes, Focus, offline expiry,
queue loss, and browser or relay state loss can suppress or delay alerts.
Deadlines and correctness depend on full sync on launch and the published
pull cadence, never notification receipt.

**Sources:** [WebKit 16.4](https://webkit.org/blog/13878/web-push-for-web-apps-on-ios-and-ipados/),
[WebKit 18.4](https://webkit.org/blog/16535/meet-declarative-web-push/),
[30-second timeout](https://github.com/WebKit/WebKit/blob/main/Source/WebCore/Modules/notifications/NotificationData.h),
[three-strike threshold](https://github.com/WebKit/WebKit/blob/main/Source/WebKit/Shared/WebPushDaemonConstants.h),
[removal implementation](https://github.com/WebKit/WebKit/blob/main/Source/WebKit/webpushd/PushService.mm),
[Apple server and error reference](https://developer.apple.com/documentation/usernotifications/sending-web-push-notifications-in-web-apps-and-browsers).
Device validation remains open: check 16.4 worker delivery, 18.4+ display
without a worker, deny/revoke/re-enable, offline expiry, and endpoint and
VAPID rotation on physical Home Screen installs.
