# Deployment boundaries

The single-system constraint applies to matchmaking coordination and durable
release state. Public-facing infrastructure may be distributed.

```text
Browser ── static frontend / CDN
   │
   └── public API ingress ── encrypted vaults, opaque requests/results
                                      │
                         private services pull requests
                         ┌────────────┴────────────┐
                    Identity issuer       Matchmaking coordinator
                    Signing authority     One system / local transactions
                    Admission state       Consent, budgets, release packages
```

## Boundaries

- Browser: generates keys, signs, encrypts and decrypts locally.
- Static frontend: separate origin and deployment authority; no external runtime
  scripts or analytics on the key-handling surface.
- Public API/storage: encrypted backups and untrusted requests; no application
  signing keys, plaintext client secrets or unreleased wrapped-key packages.
- Private issuer: membership-signing key and authoritative admission, issuance
  and status state. Independently validate requests and invitation consumption;
  a compromised public database must not reset admission limits.
- Protected encrypted-backup storage: authoritative persistence and revision
  enforcement, checked independently by the issuer before admission or rotation.
  Public ingress relays uploads without unrestricted overwrite/delete authority.
  Storage may run separately from the issuer; neither needs plaintext client keys.
- Private matchmaking coordinator: local durable commitment, accounting and
  applicant-first reciprocal release. No distributed transaction requirement.

Before release, wrapped keys traversing public infrastructure must additionally
be encrypted to the coordinator. Recipient encryption alone does not stop a
recipient from decrypting a stolen pre-release package.

Separate administration, restricted backups, deployment controls and monitoring
are required across these components. These are design boundaries, not deployed
infrastructure.

## Browser delivery trust

A compromised frontend can serve JavaScript that steals recovery phrases or
unlocked keys. Server-side separation, CSP and encrypted backups do not remove
this trust requirement. Restrict and isolate frontend deployment authority.

## Phasing

The event milestone needs the browser, public infrastructure and private issuer.
The single-system matchmaking coordinator follows later.
