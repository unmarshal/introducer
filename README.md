# Introducer

Current milestone: enrollment at a late-December event, using phrase-derived
identity, operator-issued invitations, retry-safe redemption, atomic sealing
and a publicly verifiable membership log.

**[Current specification: specs/EVENT.md](specs/EVENT.md).**
Application implementation is gated on review of the event TLA+ model.

- [Model and check evidence](specs/MODEL.md)
- [Shared terminology](UBIQUITOUS_LANGUAGE.md)
- [Future design proposal](specs/DESIGN.md): payment, rotation, discovery,
  introductions and anonymous authorization are not adopted for this milestone.

## Checks

```sh
nix develop
just models
just lint
```

`./run.sh` also enters the Nix shell automatically if TLC is unavailable.
Runs snapshot their inputs and save logs/counterexamples under ignored `runs/`.
`TLC_WORKERS` defaults to 1; `TLC_HEAP` defaults to 2g.

Old prototypes, specifications and models have been removed; their complete
pre-event source is preserved at tag `pre-event-archive` (`34fc879`).
Historical TLC run directories are local ignored evidence, not committed history.
There is no event application yet.
