# Introducer

Current milestone: enrollment at a late-December event, using phrase-derived
identity, operator-issued invitations, retry-safe redemption, atomic sealing
and a publicly verifiable membership log.

**[Current specification: specs/EVENT.md](specs/EVENT.md).**
The 71-check event model baseline is approved. The
[identity/tree compatibility profile](interop/README.md) has executable locked
vectors. The public-history reference profile has signed replay/pinning vectors;
the [local application](app/README.md) implements enrollment and browser pins.
Real-event deployment remains separate.

- [Model and check evidence](specs/MODEL.md)
- [Shared terminology](UBIQUITOUS_LANGUAGE.md)
- [Public-history format and pinning](specs/HISTORY.md)
- [Future design proposal](specs/DESIGN.md): payment, rotation, discovery,
  introductions and anonymous authorization are not adopted for this milestone.

## Checks

```sh
nix develop
just models
just lint
just interop
just app-check
```

`./run.sh` also enters the Nix shell automatically if TLC is unavailable.
Runs snapshot their inputs and save logs/counterexamples under ignored `runs/`.
`TLC_WORKERS` defaults to 1; `TLC_HEAP` defaults to 2g.

Old prototypes, specifications and models have been removed; their complete
pre-event source is preserved at tag `pre-event-archive` (`34fc879`).
Historical TLC run directories are local ignored evidence, not committed history.
## Local demo

```sh
bash app/demo.sh
```

Uses a public fixture signing key, development-only invitations and loopback HTTP.
See the [walkthrough and remaining launch requirements](app/README.md).
