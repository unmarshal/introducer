use anyhow::{Context, Result};
use rand::{rngs::OsRng, seq::SliceRandom};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde_json::{Value, json};

use super::{Community, Identity, immediate, set_setting, setting};
use proxeny_core::{
    Rejection,
    crypto::{digest, parse_epoch_key, sign_value},
    protocol::{
        self, Enrollment, EpochActivation, EpochKeyAvailability, EpochRegistration,
        EpochRegistrationRequest, HistoryUpdate, Redemption, RedemptionInput, RedemptionRequest,
        TokenSpend, WriteAccess, persona::PostingPolicy,
    },
    tree::{self, Epoch},
};

pub fn posting_policy(db: &Connection) -> Result<PostingPolicy> {
    match setting(db, "posting_policy")? {
        None => Ok(PostingPolicy::default()),
        Some(raw) => Ok(PostingPolicy::parse(&raw).context("stored posting_policy")?),
    }
}

impl Community<'_> {
    pub fn manifest(&mut self) -> Result<Value> {
        let tx = self.db.transaction()?;
        let active = active(&tx)?;
        let policy = posting_policy(&tx)?;
        let epochs = {
            let mut stmt = tx.prepare("SELECT * FROM epochs ORDER BY epoch")?;
            let rows = stmt.query_map([], read_epoch)?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        tx.commit()?;
        let signature = sign_value(
            &self.identity.seed,
            &tree::roster_payload(&self.identity.fingerprint, active, &epochs),
        );
        let pq_key_binding_sig = self.identity.pq_key_binding_signature();
        let roster_mldsa_sig = self
            .identity
            .sign_mldsa_deterministic(&tree::pq_roster_payload(
                &self.identity.fingerprint,
                &self.identity.pq_fingerprint,
                active,
                policy.as_str(),
                &epochs,
            ))?;
        Ok(json!({
            "D": &self.identity.deployment,
            "K": &self.identity.public_key,
            "F": &self.identity.fingerprint,
            "K_pq": &self.identity.mldsa_public_key,
            "F_pq": &self.identity.pq_fingerprint,
            "pq_key_binding_sig": pq_key_binding_sig,
            "active_epoch": active,
            "posting_policy": policy.as_str(),
            "epochs": epochs,
            "roster_signature": signature,
            "roster_mldsa_sig": roster_mldsa_sig,
        }))
    }

    pub fn snapshot(&mut self, epoch: i64) -> Result<Value> {
        let tx = self.db.transaction()?;
        let config = get_epoch(&tx, epoch)?;
        let log = history(&tx, epoch)?;
        let state = tree::replay_history(&self.identity.deployment, &config.fingerprint, &log)
            .context("replaying persisted history")?;
        let (checkpoint, checkpoint_mldsa_sig): (String, Option<String>) = tx.query_row(
            "SELECT envelope, mldsa_sig FROM checkpoints WHERE epoch = ? AND sequence = ?",
            params![epoch, state.length()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        tx.commit()?;
        let checkpoint: Value = serde_json::from_str(&checkpoint)?;
        let checkpoint_mldsa_sig =
            checkpoint_mldsa_sig.context("missing checkpoint ML-DSA signature")?;
        Ok(json!({
            "epoch": epoch,
            "log": log,
            "members": state.members(),
            "checkpoint": checkpoint,
            "checkpoint_mldsa_sig": checkpoint_mldsa_sig,
        }))
    }

    pub fn register_epoch(&mut self, body: &Value, now: i64) -> Result<Value> {
        let request = EpochRegistrationRequest::parse(body)?;
        let epoch = request.epoch.get();
        let tx = immediate(self.db)?;
        let existing = find_epoch(&tx, epoch)?;
        let mut key_availability = EpochKeyAvailability::Available;
        if let Some(key) = &request.key {
            let pinned: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM epochs WHERE key_id = ?)",
                [&key.key_id],
                |row| row.get(0),
            )?;
            if pinned {
                key_availability = EpochKeyAvailability::Pinned;
            }
        }
        let plan = protocol::plan_epoch_registration(EpochRegistration {
            deployment: &self.identity.deployment,
            public_key: &self.identity.public_key,
            active_epoch: active(&tx)?,
            existing,
            existing_read_token_hash: read_token_hash(&tx, epoch)?,
            request: &request,
            now,
            key_availability,
            capacity: self.max_leaves,
        })?;
        let config = plan.config;
        if let Some(mint) = plan.initial_mint {
            tx.execute(
                "INSERT INTO epochs VALUES (?, ?, ?, ?, ?, ?)",
                params![
                    config.epoch,
                    config.spki,
                    config.key_id,
                    config.opens,
                    config.closes,
                    config.fingerprint
                ],
            )?;
            save_update(&tx, self.identity, epoch, &mint)?;
        } else if plan.activation == EpochActivation::Activate {
            // Capacity may have increased while this epoch was staged.
            mint_epoch(&tx, self.identity, &config, self.max_leaves)?;
        }
        if let Some(hash) = plan.pin_read_token_hash {
            tx.execute(
                "INSERT INTO epoch_read_tokens (epoch, token_hash) VALUES (?, ?)",
                params![epoch, hash],
            )?;
        }
        if let Some(outgoing) = plan.seal_outgoing {
            seal(&tx, self.identity, &get_epoch(&tx, outgoing)?)?;
        }
        match plan.activation {
            EpochActivation::RegisterOnly => {}
            EpochActivation::Activate => set_setting(&tx, "active_epoch", &epoch.to_string())?,
        }
        let mut response = serde_json::to_value(config)?;
        response["active_epoch"] = json!(active(&tx)?);
        tx.commit()?;
        Ok(response)
    }

    pub fn redeem(
        &mut self,
        body: &Value,
        now: i64,
        access: WriteAccess,
    ) -> Result<(Transaction<'_>, Redemption)> {
        let request = RedemptionRequest::parse(body)?;
        let epoch = request.epoch.get();
        let leaf = request.commitment.as_str();
        let token = digest(&request.message);

        let tx = immediate(self.db)?;
        let config = get_epoch(&tx, epoch)?;
        let key = parse_epoch_key(&config.spki).context("invalid stored RSA key")?;
        let (pending_token, sealed, spent, spent_count) = tx.query_row(
            "SELECT
                (SELECT token_hash FROM pending WHERE epoch = ?1 AND commitment = ?3),
                EXISTS (SELECT 1 FROM members WHERE epoch = ?1 AND commitment = ?3),
                EXISTS (SELECT 1 FROM spent WHERE epoch = ?1 AND token_hash = ?2),
                (SELECT count(*) FROM spent WHERE epoch = ?1)",
            params![epoch, token, leaf],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                ))
            },
        )?;
        let enrollment = match (pending_token.as_deref(), sealed) {
            (Some(token_hash), _) => Enrollment::Pending { token_hash },
            (None, true) => Enrollment::Sealed,
            (None, false) => Enrollment::Missing,
        };
        let token_spend = match spent {
            true => TokenSpend::Spent,
            false => TokenSpend::Unspent,
        };
        let minted: String = tx.query_row("SELECT json_extract(entry, '$[8]') FROM history WHERE epoch = ? ORDER BY sequence DESC LIMIT 1",
            [epoch], |r| r.get(0))?;
        let capacity = self.max_leaves.min(minted.parse()?);
        let decision = protocol::decide_redemption(
            RedemptionInput {
                access,
                active_epoch: active(&tx)?,
                config: &config,
                now,
                enrollment,
                token_hash: &token,
                token_spend,
                spent_count,
                capacity,
            },
            || key.verify_renewal(&request.message, &request.signature),
        )?;
        if decision == Redemption::Accept {
            tx.execute("INSERT INTO spent VALUES (?, ?)", params![epoch, token])?;
            tx.execute(
                "INSERT INTO pending VALUES (?, ?, ?)",
                params![epoch, token, leaf],
            )?;
        }
        Ok((tx, decision))
    }

    pub fn seal(&mut self, body: &Value) -> Result<Value> {
        protocol::fields(body, &["epoch"], &[])?;
        let epoch = protocol::epoch(&body["epoch"])?.get();
        let tx = immediate(self.db)?;
        let response = seal(&tx, self.identity, &get_epoch(&tx, epoch)?)?;
        tx.commit()?;
        Ok(response)
    }
}

pub fn active(db: &Connection) -> Result<Option<i64>> {
    Ok(setting(db, "active_epoch")?
        .map(|epoch| epoch.parse())
        .transpose()?)
}

pub(super) fn sealed_root(db: &Connection, epoch: i64) -> Result<String> {
    Ok(db.query_row("SELECT json_extract(entry, '$[11]') FROM history WHERE epoch = ? ORDER BY sequence DESC LIMIT 1",
        [epoch], |r| r.get(0))?)
}

fn read_epoch(row: &Row<'_>) -> rusqlite::Result<Epoch> {
    Ok(Epoch {
        epoch: row.get(0)?,
        spki: row.get(1)?,
        key_id: row.get(2)?,
        opens: row.get(3)?,
        closes: row.get(4)?,
        fingerprint: row.get(5)?,
    })
}

fn find_epoch(db: &Connection, epoch: i64) -> Result<Option<Epoch>> {
    Ok(db
        .query_row("SELECT * FROM epochs WHERE epoch = ?", [epoch], read_epoch)
        .optional()?)
}

pub(super) fn get_epoch(db: &Connection, epoch: i64) -> Result<Epoch> {
    find_epoch(db, epoch)?.ok_or_else(|| Rejection::new(404, "Unknown epoch").into())
}

fn history(db: &Connection, epoch: i64) -> Result<Vec<Value>> {
    let mut stmt = db.prepare("SELECT entry FROM history WHERE epoch = ? ORDER BY sequence")?;
    let rows = stmt.query_map([epoch], |r| r.get::<_, String>(0))?;
    rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
}

struct SignedCheckpoint {
    envelope: Value,
    mldsa_sig: String,
}

fn save_update(
    db: &Connection,
    identity: &Identity,
    epoch: i64,
    update: &HistoryUpdate,
) -> Result<SignedCheckpoint> {
    let envelope = json!([
        update.checkpoint,
        sign_value(&identity.seed, &update.checkpoint)
    ]);
    let mldsa_sig = identity.sign_mldsa(&tree::pq_checkpoint_payload(
        &identity.mldsa_public_key_hash,
        &update.checkpoint,
    ))?;
    db.execute(
        "INSERT INTO history VALUES (?, ?, ?)",
        params![epoch, update.sequence, update.entry.to_string()],
    )?;
    db.execute(
        "INSERT INTO checkpoints VALUES (?, ?, ?, ?)",
        params![epoch, update.sequence, envelope.to_string(), mldsa_sig],
    )?;
    Ok(SignedCheckpoint {
        envelope,
        mldsa_sig,
    })
}

fn mint_epoch(
    db: &Connection,
    identity: &Identity,
    config: &Epoch,
    capacity: usize,
) -> Result<Option<Value>> {
    let d = &identity.deployment;
    let state = tree::replay_history(d, &config.fingerprint, &history(db, config.epoch)?)
        .context("replaying persisted history")?;
    Ok(
        protocol::plan_mid_epoch_mint(d, &config.fingerprint, state, capacity)?
            .map(|update| save_update(db, identity, config.epoch, &update))
            .transpose()?
            .map(|saved| saved.envelope),
    )
}

pub fn mint_capacity(
    db: &Connection,
    identity: &Identity,
    capacity: usize,
) -> Result<Option<Value>> {
    let Some(epoch) = active(db)? else {
        return Ok(None);
    };
    mint_epoch(db, identity, &get_epoch(db, epoch)?, capacity)
}

fn seal(db: &Connection, identity: &Identity, config: &Epoch) -> Result<Value> {
    let epoch = config.epoch;
    let state = tree::replay_history(
        &identity.deployment,
        &config.fingerprint,
        &history(db, epoch)?,
    )
    .context("replaying persisted history")?;
    let sequence = state.length();
    let mut stmt = db.prepare("SELECT commitment FROM pending WHERE epoch = ?")?;
    let mut batch = stmt
        .query_map([epoch], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    batch.shuffle(&mut OsRng);
    let plan = protocol::plan_seal(&identity.deployment, &config.fingerprint, state, batch)?;
    let (checkpoint, checkpoint_mldsa_sig) = if let Some(update) = &plan.update {
        let mut insert = db.prepare("INSERT INTO members VALUES (?, ?, ?)")?;
        for (position, commitment) in &plan.members {
            insert.execute(params![epoch, position, commitment])?;
        }
        db.execute("DELETE FROM pending WHERE epoch = ?", [epoch])?;
        let saved = save_update(db, identity, epoch, update)?;
        (saved.envelope, saved.mldsa_sig)
    } else {
        let (saved, mldsa_sig): (String, Option<String>) = db.query_row(
            "SELECT envelope, mldsa_sig FROM checkpoints WHERE epoch = ? AND sequence = ?",
            params![epoch, sequence],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mldsa_sig = mldsa_sig.context("missing checkpoint ML-DSA signature")?;
        (serde_json::from_str(&saved)?, mldsa_sig)
    };
    debug_assert_eq!(checkpoint[0], plan.checkpoint);
    Ok(json!({
        "epoch": epoch,
        "added": plan.members.len(),
        "checkpoint": checkpoint,
        "checkpoint_mldsa_sig": checkpoint_mldsa_sig,
    }))
}

pub(super) fn read_token_hash(db: &Connection, epoch: i64) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT token_hash FROM epoch_read_tokens WHERE epoch = ?",
            [epoch],
            |row| row.get(0),
        )
        .optional()?)
}
