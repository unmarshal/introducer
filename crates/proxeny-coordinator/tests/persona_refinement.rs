use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result};
use proxeny_coordinator::storage::{self, Community, Identity};
use proxeny_core::{crypto::digest, protocol::WriteAccess};
use rusqlite::Connection;
use serde_json::{Value, json};

const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z
const MEMBERS: [&str; 2] = ["Alice", "Bob"];
const HANDLES: [&str; 3] = ["H1", "H2", "H3"];

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Result<Self> {
        let mut bytes = [0_u8; 8];
        let seed = storage::random_seed()?;
        bytes.copy_from_slice(&seed[..8]);
        let path = env::temp_dir().join(format!("{prefix}-{}", hex::encode(bytes)));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModelState {
    active_epoch: i64,
    persona_status: BTreeMap<(&'static str, u8), &'static str>,
    persona_handle: BTreeMap<(&'static str, u8), &'static str>,
    claimed_handles: BTreeSet<&'static str>,
    used_slots: BTreeSet<(i64, &'static str, u8)>,
    epoch_personas: BTreeSet<(i64, &'static str, u8)>,
    posts: BTreeSet<(i64, &'static str, &'static str, u8)>,
}

struct Lookup {
    pk_to_key: BTreeMap<String, (&'static str, u8)>,
    hash_to_handle: BTreeMap<String, &'static str>,
    slot_nullifier: BTreeMap<(i64, String, String), (&'static str, u8)>,
}

impl Lookup {
    fn from_fixture(fixture: &Value) -> Self {
        let mut pk_to_key = BTreeMap::new();
        for member in MEMBERS {
            for generation in [0_u8, 1] {
                let hash = fixture["pkHashes"][format!("{member}:{generation}")]
                    .as_str()
                    .expect("pkHash")
                    .to_owned();
                pk_to_key.insert(hash, (member, generation));
            }
        }
        let mut hash_to_handle = BTreeMap::new();
        for handle in HANDLES {
            let hash = fixture["handles"][handle]
                .as_str()
                .expect("handle hash")
                .to_owned();
            hash_to_handle.insert(hash, handle);
        }
        let mut slot_nullifier = BTreeMap::new();
        for (key, value) in fixture["claims"].as_object().expect("claims") {
            let parts: Vec<&str> = key.split(':').collect();
            let member = if parts[0] == "Alice" { "Alice" } else { "Bob" };
            let epoch: i64 = parts[3].parse().expect("epoch");
            let slot: u8 = parts[4].parse().expect("slot");
            let scope = value["proof"]["scope"].as_str().expect("scope").to_owned();
            let nullifier = value["proof"]["nullifier"]
                .as_str()
                .expect("nullifier")
                .to_owned();
            slot_nullifier.insert((epoch, scope, nullifier), (member, slot));
        }
        for (key, value) in fixture["activations"].as_object().expect("activations") {
            let parts: Vec<&str> = key.split(':').collect();
            let member = if parts[0] == "Alice" { "Alice" } else { "Bob" };
            let epoch: i64 = parts[2].parse().expect("epoch");
            let slot: u8 = parts[3].parse().expect("slot");
            let scope = value["proof"]["scope"].as_str().expect("scope").to_owned();
            let nullifier = value["proof"]["nullifier"]
                .as_str()
                .expect("nullifier")
                .to_owned();
            slot_nullifier.insert((epoch, scope, nullifier), (member, slot));
        }
        Self {
            pk_to_key,
            hash_to_handle,
            slot_nullifier,
        }
    }
}

struct Harness {
    _dir: TempDir,
    db: Connection,
    identity: Identity,
    fixture: Value,
    lookup: Lookup,
}

impl Harness {
    fn new(fixture: Value) -> Result<Self> {
        let dir = TempDir::new("proxeny-persona-refinement")?;
        let mut db = storage::connect(&dir.0.join("coordinator.sqlite"))?;
        let deployment = fixture["deployment"].as_str().expect("deployment");
        let identity = storage::initialize(&mut db, deployment)?;
        let tx = storage::immediate(&mut db)?;
        storage::mint_capacity(&tx, &identity, 8)?;
        tx.commit()?;
        let lookup = Lookup::from_fixture(&fixture);
        let mut harness = Self {
            _dir: dir,
            db,
            identity,
            fixture,
            lookup,
        };
        harness.open_and_seal_epoch1()?;
        Ok(harness)
    }

    fn community(&mut self) -> Community<'_> {
        Community {
            db: &mut self.db,
            identity: &self.identity,
            max_leaves: 8,
            clock: || Ok(NOW),
        }
    }

    fn open_and_seal_epoch1(&mut self) -> Result<()> {
        let spki = self.fixture["epoch1Spki"].clone();
        let redemptions = self.fixture["redemptions1"]
            .as_array()
            .expect("redemptions1")
            .clone();
        self.community().register_epoch(
            &json!({
                "epoch": 1, "spki": spki, "opens": NOW - 60, "closes": NOW + 3600,
                "read_token_hash": digest(&[0x11; 32])
            }),
            NOW,
        )?;
        for redemption in redemptions {
            let mut community = self.community();
            let (tx, _) = community.redeem(&redemption, NOW, WriteAccess::Writable)?;
            tx.commit()?;
            // Seal one member at a time so Rolling Append preserves [Alice, Bob] leaf order
            // matching the real Groth16 proofs in persona-refinement.json.
            self.community().seal(&json!({"epoch": 1}))?;
        }
        Ok(())
    }

    fn advance_to_epoch2(&mut self) -> Result<()> {
        let spki = self.fixture["epoch2Spki"].clone();
        let redemptions = self.fixture["redemptions2"]
            .as_array()
            .expect("redemptions2")
            .clone();
        self.community().register_epoch(
            &json!({
                "epoch": 2, "spki": spki, "opens": NOW - 60, "closes": NOW + 3600,
                "read_token_hash": digest(&[0x22; 32])
            }),
            NOW,
        )?;
        for redemption in redemptions {
            let mut community = self.community();
            let (tx, _) = community.redeem(&redemption, NOW, WriteAccess::Writable)?;
            tx.commit()?;
        }
        self.community().seal(&json!({"epoch": 2}))?;
        Ok(())
    }

    fn snapshot(&self) -> Result<ModelState> {
        let active_epoch = storage::active(&self.db)?.expect("active epoch");
        let mut persona_status = BTreeMap::new();
        let mut persona_handle = BTreeMap::new();
        for member in MEMBERS {
            for generation in [0_u8, 1] {
                persona_status.insert((member, generation), "unclaimed");
                persona_handle.insert((member, generation), "none");
            }
        }
        let mut claimed_handles = BTreeSet::new();
        {
            let mut stmt = self
                .db
                .prepare("SELECT persona_pk_hash, handle_hash, status FROM personas")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (pk_hash, handle_hash, status) = row?;
                let key = *self.lookup.pk_to_key.get(&pk_hash).expect("known pk_hash");
                let handle = *self
                    .lookup
                    .hash_to_handle
                    .get(&handle_hash)
                    .expect("known handle_hash");
                let status = match status.as_str() {
                    "active" => "active",
                    "burned" => "burned",
                    "muted" => "muted",
                    other => panic!("unexpected status {other}"),
                };
                persona_status.insert(key, status);
                persona_handle.insert(key, handle);
                claimed_handles.insert(handle);
            }
        }
        let mut used_slots = BTreeSet::new();
        {
            let mut stmt = self
                .db
                .prepare("SELECT epoch, scope_hash, nullifier FROM nullifiers")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (epoch, scope, nullifier) = row?;
                if let Some(&(member, slot)) =
                    self.lookup.slot_nullifier.get(&(epoch, scope, nullifier))
                {
                    used_slots.insert((epoch, member, slot));
                }
            }
        }
        let mut epoch_personas = BTreeSet::new();
        {
            let mut stmt = self
                .db
                .prepare("SELECT epoch, persona_pk_hash FROM persona_epochs")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (epoch, pk_hash) = row?;
                let (member, generation) =
                    *self.lookup.pk_to_key.get(&pk_hash).expect("known pk_hash");
                epoch_personas.insert((epoch, member, generation));
            }
        }
        let mut posts = BTreeSet::new();
        {
            let mut stmt = self.db.prepare(
                "SELECT epoch, persona_pk_hash FROM board_posts WHERE persona_pk_hash IS NOT NULL",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (epoch, pk_hash) = row?;
                let (member, generation) =
                    *self.lookup.pk_to_key.get(&pk_hash).expect("known pk_hash");
                posts.insert((epoch, member, member, generation));
            }
        }
        Ok(ModelState {
            active_epoch,
            persona_status,
            persona_handle,
            claimed_handles,
            used_slots,
            epoch_personas,
            posts,
        })
    }
}

fn assert_invariants(state: &ModelState) {
    // HandleUniqueness + ClaimedMatchesAssigned
    let mut assigned = BTreeSet::new();
    for &handle in state.persona_handle.values() {
        if handle != "none" {
            assert!(assigned.insert(handle), "duplicate handle {handle}");
        }
    }
    assert_eq!(state.claimed_handles, assigned, "ClaimedMatchesAssigned");

    // BoundedActivationsPerMemberPerEpoch + EpochActivationsMatchUsedSlots
    for epoch in [1_i64, 2] {
        for member in MEMBERS {
            let activations = state
                .epoch_personas
                .iter()
                .filter(|&&(e, m, _)| e == epoch && m == member)
                .count();
            let slots = state
                .used_slots
                .iter()
                .filter(|&&(e, m, _)| e == epoch && m == member)
                .count();
            assert!(activations <= 2, "BoundedActivationsPerMemberPerEpoch");
            assert_eq!(activations, slots, "EpochActivationsMatchUsedSlots");
        }
    }

    // PostRequiresActiveOwnerAndEpochActivation + RevokedMemberSilentInEpoch2
    for &(epoch, author, owner, generation) in &state.posts {
        assert_eq!(author, owner);
        assert!(epoch == 1 || author != "Bob", "RevokedMemberSilentInEpoch2");
        assert!(
            state.epoch_personas.contains(&(epoch, owner, generation)),
            "PostRequiresActiveOwnerAndEpochActivation"
        );
    }
    for &(epoch, member, _) in &state.epoch_personas {
        assert!(epoch == 1 || member != "Bob", "RevokedMemberSilentInEpoch2");
    }
}

fn assert_transition(prev: &ModelState, curr: &ModelState) {
    assert!(
        prev.claimed_handles.is_subset(&curr.claimed_handles),
        "ClaimedHandlesArePermanent"
    );
    for (key, &prev_handle) in &prev.persona_handle {
        if prev_handle != "none" {
            assert_eq!(
                curr.persona_handle[key], prev_handle,
                "HandlesNeverChangeOnceAssigned"
            );
        }
    }
    for (key, &prev_status) in &prev.persona_status {
        let next_status = curr.persona_status[key];
        if prev_status == "burned" {
            assert_eq!(next_status, "burned", "BurnIsTerminal");
        }
        if prev_status == "muted" {
            assert!(
                matches!(next_status, "muted" | "burned"),
                "MuteNeverUnmutes"
            );
        }
    }
    for post in curr.posts.difference(&prev.posts) {
        assert_eq!(
            prev.persona_status[&(post.2, post.3)],
            "active",
            "NewPostRequiresActiveStatus"
        );
    }
    for ep in curr.epoch_personas.difference(&prev.epoch_personas) {
        assert_eq!(
            curr.persona_status[&(ep.1, ep.2)],
            "active",
            "NewActivationRequiresActiveStatus"
        );
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 & 0xffff_ffff).expect("32-bit mask fits usize")
    }
}

#[test]
fn randomized_coordinator_refines_all_personas_tla_invariants() -> Result<()> {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/persona-refinement.json"))?;
    let mut accepted_transitions = 0_usize;
    let mut rejected_attempts = 0_usize;

    for seed in 1_u64..=24 {
        let mut harness = Harness::new(fixture.clone())?;
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut prev = harness.snapshot()?;
        assert_invariants(&prev);
        let mut post_slot_cursor: BTreeMap<(&str, i64), u8> = BTreeMap::new();

        for step in 0..35 {
            let active_epoch = prev.active_epoch;
            let action = rng.next() % 10;
            let result = match action {
                0..=2 => {
                    let member = MEMBERS[rng.next() % 2];
                    let generation = u8::try_from(rng.next() % 2)?;
                    let handle = HANDLES[rng.next() % 3];
                    let slot = u8::try_from(rng.next() % 2)?;
                    let key = format!("{member}:{generation}:{handle}:{active_epoch}:{slot}");
                    harness.fixture["claims"].get(&key).cloned().map_or_else(
                        || Err(anyhow::anyhow!("no epoch2 claim for revoked Bob")),
                        |body| {
                            harness
                                .community()
                                .claim_persona(&body, NOW, |_| Ok(()))
                                .and_then(storage::PendingWrite::commit)
                        },
                    )
                }
                3..=4 => {
                    let member = MEMBERS[rng.next() % 2];
                    let generation = u8::try_from(rng.next() % 2)?;
                    let slot = u8::try_from(rng.next() % 2)?;
                    let body = harness.fixture["activations"]
                        [format!("{member}:{generation}:{active_epoch}:{slot}")]
                    .clone();
                    harness
                        .community()
                        .activate_persona(&body, |_| Ok(()))
                        .and_then(storage::PendingWrite::commit)
                }
                5 => {
                    let member = MEMBERS[rng.next() % 2];
                    let generation = u8::try_from(rng.next() % 2)?;
                    let body = harness.fixture["burns"][format!("{member}:{generation}")].clone();
                    harness.community().burn_persona(&body)
                }
                6 => {
                    let member = MEMBERS[rng.next() % 2];
                    let generation = u8::try_from(rng.next() % 2)?;
                    let hash =
                        harness.fixture["pkHashes"][format!("{member}:{generation}")].clone();
                    harness
                        .community()
                        .mute_persona(&json!({"persona_pk_hash": hash}))
                }
                7..=8 => {
                    let member = MEMBERS[rng.next() % 2];
                    let generation = u8::try_from(rng.next() % 2)?;
                    let cursor = post_slot_cursor.entry((member, active_epoch)).or_insert(0);
                    let slot = if member == "Bob" && active_epoch == 2 {
                        0
                    } else {
                        (*cursor).min(3)
                    };
                    let body = harness.fixture["posts"]
                        [format!("{member}:{generation}:{active_epoch}:{slot}")]
                    .clone();
                    let outcome = harness
                        .community()
                        .encrypted_write(
                            proxeny_core::protocol::ObjectKind::Board,
                            &body,
                            NOW,
                            |_| Ok(()),
                        )
                        .and_then(storage::PendingWrite::commit);
                    if outcome.is_ok() && *cursor < 3 {
                        *cursor += 1;
                    }
                    outcome
                }
                _ => {
                    if active_epoch == 1 && step >= 12 {
                        harness.advance_to_epoch2().map(|()| json!({"epoch": 2}))
                    } else {
                        Err(anyhow::anyhow!("not advancing epoch"))
                    }
                }
            };

            let curr = harness.snapshot()?;
            assert_invariants(&curr);
            assert_transition(&prev, &curr);
            if result.is_ok() {
                accepted_transitions += 1;
            } else {
                rejected_attempts += 1;
                assert_eq!(
                    curr, prev,
                    "rejected action mutated SQLite state (seed={seed}, step={step})"
                );
            }
            prev = curr;
        }
    }

    assert!(accepted_transitions > 100);
    assert!(rejected_attempts > 100);
    Ok(())
}

fn format_tla_state(state: &ModelState) -> String {
    let mut out = String::from("  [\n");
    writeln!(out, "    activeEpoch |-> {},", state.active_epoch).unwrap();

    out.push_str("    personaStatus |-> (\n");
    for (index, ((member, generation), status)) in state.persona_status.iter().enumerate() {
        let sep = if index == 0 { "      " } else { "      @@ " };
        writeln!(
            out,
            "{sep}([member |-> {member}, gen |-> {generation}] :> \"{status}\")"
        )
        .unwrap();
    }
    out.push_str("    ),\n");

    out.push_str("    personaHandle |-> (\n");
    for (index, ((member, generation), handle)) in state.persona_handle.iter().enumerate() {
        let sep = if index == 0 { "      " } else { "      @@ " };
        let value = if *handle == "none" {
            "\"none\"".to_owned()
        } else {
            (*handle).to_owned()
        };
        writeln!(
            out,
            "{sep}([member |-> {member}, gen |-> {generation}] :> {value})"
        )
        .unwrap();
    }
    out.push_str("    ),\n");

    let handles = state
        .claimed_handles
        .iter()
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(out, "    claimedHandles |-> {{{handles}}},").unwrap();

    let slots = state
        .used_slots
        .iter()
        .map(|(e, m, s)| format!("[epoch |-> {e}, member |-> {m}, slot |-> {s}]"))
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(out, "    usedSlots |-> {{{slots}}},").unwrap();

    let eps = state
        .epoch_personas
        .iter()
        .map(|(e, m, g)| format!("[epoch |-> {e}, key |-> [member |-> {m}, gen |-> {g}]]"))
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(out, "    epochPersonas |-> {{{eps}}},").unwrap();

    let posts = state
        .posts
        .iter()
        .map(|(e, a, m, g)| {
            format!("[epoch |-> {e}, author |-> {a}, key |-> [member |-> {m}, gen |-> {g}]]")
        })
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(out, "    posts |-> {{{posts}}}").unwrap();
    out.push_str("  ]");
    out
}

fn write_trace_module(path: &Path, states: &[ModelState]) -> Result<()> {
    let mut content = String::from(
        "---------------------- MODULE PersonaTraceData ----------------------\n\
         EXTENDS TLC, Naturals, FiniteSets, Personas\n\
         CONSTANTS H1, H2, H3\n\n\
         Trace == <<\n",
    );
    for (index, state) in states.iter().enumerate() {
        content.push_str(&format_tla_state(state));
        if index + 1 < states.len() {
            content.push_str(",\n");
        } else {
            content.push('\n');
        }
    }
    content.push_str(">>\n=====================================================================\n");
    fs::write(path, content)?;
    Ok(())
}

fn run_tlc_on_trace(states: &[ModelState]) -> Result<std::process::Output> {
    let dir = TempDir::new("proxeny-tlc-trace")?;
    let specs_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../specs");
    fs::copy(specs_dir.join("Personas.tla"), dir.0.join("Personas.tla"))?;
    fs::copy(
        specs_dir.join("TracePersonas.tla"),
        dir.0.join("TracePersonas.tla"),
    )?;
    fs::copy(
        specs_dir.join("TracePersonas.cfg"),
        dir.0.join("TracePersonas.cfg"),
    )?;
    write_trace_module(&dir.0.join("PersonaTraceData.tla"), states)?;
    let meta = dir.0.join("meta");
    fs::create_dir_all(&meta)?;
    Command::new("tlc")
        .args(["-workers", "1", "-metadir"])
        .arg(&meta)
        .arg("TracePersonas.tla")
        .current_dir(&dir.0)
        .output()
        .context("running tlc on real SQLite persona trace")
}

#[test]
fn real_sqlite_trace_passes_tlc_trace_validation() -> Result<()> {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/persona-refinement.json"))?;
    let mut harness = Harness::new(fixture)?;
    let mut trace = vec![harness.snapshot()?];

    let record = |harness: &Harness, trace: &mut Vec<ModelState>| -> Result<()> {
        let state = harness.snapshot()?;
        assert_invariants(&state);
        assert_transition(trace.last().expect("prev"), &state);
        trace.push(state);
        Ok(())
    };

    // 1. Alice claims H1 on slot 0 and posts in Epoch 1.
    let body = harness.fixture["claims"]["Alice:0:H1:1:0"].clone();
    harness
        .community()
        .claim_persona(&body, NOW, |_| Ok(()))?
        .commit()?;
    record(&harness, &mut trace)?;

    let body = harness.fixture["posts"]["Alice:0:1:0"].clone();
    harness
        .community()
        .encrypted_write(
            proxeny_core::protocol::ObjectKind::Board,
            &body,
            NOW,
            |_| Ok(()),
        )?
        .commit()?;
    record(&harness, &mut trace)?;

    // 2. Bob claims H3 on slot 0 and posts in Epoch 1; duplicate handle H1 is rejected.
    let dup = harness.fixture["claims"]["Bob:0:H1:1:0"].clone();
    assert!(
        harness
            .community()
            .claim_persona(&dup, NOW, |_| Ok(()))
            .is_err()
    );
    record(&harness, &mut trace)?;

    let body = harness.fixture["claims"]["Bob:0:H3:1:0"].clone();
    harness
        .community()
        .claim_persona(&body, NOW, |_| Ok(()))?
        .commit()?;
    record(&harness, &mut trace)?;

    let body = harness.fixture["posts"]["Bob:0:1:0"].clone();
    harness
        .community()
        .encrypted_write(
            proxeny_core::protocol::ObjectKind::Board,
            &body,
            NOW,
            |_| Ok(()),
        )?
        .commit()?;
    record(&harness, &mut trace)?;

    // 3. Alice permanently burns H1; muting burned H1 and posting as H1 are rejected.
    let burn = harness.fixture["burns"]["Alice:0"].clone();
    harness.community().burn_persona(&burn)?;
    record(&harness, &mut trace)?;

    let hash_a0 = harness.fixture["pkHashes"]["Alice:0"].clone();
    assert!(
        harness
            .community()
            .mute_persona(&json!({"persona_pk_hash": hash_a0}))
            .is_err()
    );
    record(&harness, &mut trace)?;

    let post_burned = harness.fixture["posts"]["Alice:0:1:1"].clone();
    assert!(
        harness
            .community()
            .encrypted_write(
                proxeny_core::protocol::ObjectKind::Board,
                &post_burned,
                NOW,
                |_| Ok(()),
            )
            .is_err()
    );
    record(&harness, &mut trace)?;

    // 4. Alice cannot reclaim burned H1, but immediately rotates to H2 on slot 1 and posts.
    let reclaim = harness.fixture["claims"]["Alice:1:H1:1:1"].clone();
    assert!(
        harness
            .community()
            .claim_persona(&reclaim, NOW, |_| Ok(()))
            .is_err()
    );
    record(&harness, &mut trace)?;

    let rotate = harness.fixture["claims"]["Alice:1:H2:1:1"].clone();
    harness
        .community()
        .claim_persona(&rotate, NOW, |_| Ok(()))?
        .commit()?;
    record(&harness, &mut trace)?;

    let post_a1 = harness.fixture["posts"]["Alice:1:1:2"].clone();
    harness
        .community()
        .encrypted_write(
            proxeny_core::protocol::ObjectKind::Board,
            &post_a1,
            NOW,
            |_| Ok(()),
        )?
        .commit()?;
    record(&harness, &mut trace)?;

    // 5. Stewards mute Bob's H3; Bob's subsequent post is rejected.
    let hash_b0 = harness.fixture["pkHashes"]["Bob:0"].clone();
    harness
        .community()
        .mute_persona(&json!({"persona_pk_hash": hash_b0}))?;
    record(&harness, &mut trace)?;

    let post_b0_muted = harness.fixture["posts"]["Bob:0:1:1"].clone();
    assert!(
        harness
            .community()
            .encrypted_write(
                proxeny_core::protocol::ObjectKind::Board,
                &post_b0_muted,
                NOW,
                |_| Ok(()),
            )
            .is_err()
    );
    record(&harness, &mut trace)?;

    // 6. Cutover Epoch 1 -> Epoch 2 (Bob revoked). Bob's Epoch 2 activation is rejected.
    harness.advance_to_epoch2()?;
    record(&harness, &mut trace)?;

    let bob_e2 = harness.fixture["activations"]["Bob:0:2:0"].clone();
    assert!(
        harness
            .community()
            .activate_persona(&bob_e2, |_| Ok(()))
            .is_err()
    );
    record(&harness, &mut trace)?;

    // 7. Alice's burned H1 cannot activate in Epoch 2; active H2 activates on slot 0 and posts.
    let a0_e2 = harness.fixture["activations"]["Alice:0:2:0"].clone();
    assert!(
        harness
            .community()
            .activate_persona(&a0_e2, |_| Ok(()))
            .is_err()
    );
    record(&harness, &mut trace)?;

    let a1_e2 = harness.fixture["activations"]["Alice:1:2:0"].clone();
    harness
        .community()
        .activate_persona(&a1_e2, |_| Ok(()))?
        .commit()?;
    record(&harness, &mut trace)?;

    let a1_e2_dup = harness.fixture["activations"]["Alice:1:2:1"].clone();
    assert!(
        harness
            .community()
            .activate_persona(&a1_e2_dup, |_| Ok(()))
            .is_err()
    );
    record(&harness, &mut trace)?;

    let post_a1_e2 = harness.fixture["posts"]["Alice:1:2:0"].clone();
    harness
        .community()
        .encrypted_write(
            proxeny_core::protocol::ObjectKind::Board,
            &post_a1_e2,
            NOW,
            |_| Ok(()),
        )?
        .commit()?;
    record(&harness, &mut trace)?;

    // 8. Stewards mute Alice's H2; Alice burns muted H2 permanently.
    let hash_a1 = harness.fixture["pkHashes"]["Alice:1"].clone();
    harness
        .community()
        .mute_persona(&json!({"persona_pk_hash": hash_a1}))?;
    record(&harness, &mut trace)?;

    let burn_a1 = harness.fixture["burns"]["Alice:1"].clone();
    harness.community().burn_persona(&burn_a1)?;
    record(&harness, &mut trace)?;

    if Command::new("tlc").arg("-h").output().is_err() {
        // Outside nix develop / Nix sandbox, Rust invariant checks above still ran in full.
        return Ok(());
    }

    let output = run_tlc_on_trace(&trace)?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success()
            && stdout.contains("Model checking completed. No error has been found."),
        "TLC trace validation failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );

    // Negative meta-test: corrupting a real step (un-burning Alice's burned persona)
    // must be rejected by TLC, proving TracePersonas.tla does not pass vacuously.
    let mut corrupted = trace;
    let mut bad_state = corrupted.last().expect("last state").clone();
    bad_state.persona_status.insert(("Alice", 1), "active");
    corrupted.push(bad_state);
    let bad_output = run_tlc_on_trace(&corrupted)?;
    assert!(
        !bad_output.status.success(),
        "TLC must reject a corrupted trace that un-burns a persona"
    );

    Ok(())
}
