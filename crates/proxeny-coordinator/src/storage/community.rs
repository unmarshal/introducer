use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde_json::{Value, json};

use super::{Community, PendingWrite, enrollment, immediate, set_setting, utc_date};
use proxeny_core::{
    Rejection,
    protocol::persona::{
        EpochPresence, MutePersonaRequest, PersonaActivation, PersonaBurn, PersonaBurnDecision,
        PersonaClaim, PersonaMuteDecision, PersonaStatus, PersonaUnmuteDecision,
        PostingPolicyRequest, decide_persona_activation, decide_persona_burn, decide_persona_mute,
        decide_persona_post, decide_persona_unmute, decide_post_attribution,
    },
    protocol::{
        self, Deposit, Envelope, Intro, IntroAction, IntroParty, ReadTokenHeader, Role,
        community::{
            BoardDeleteDecision, BoardDeleteInput, BoardDeleteRequest, BoardEditInput,
            BoardEditRequest, BoardItemKind, BoardPersonaState, BoardPostState, BoardRevision,
            EditPubKeyHash, EncryptedWrite, EpochLookup, IntroDeposit, ModeratedObject, ObjectKind,
            PollVote, PostVisibility, PrivateMessageDeleteDecision, PrivateMessageDeleteInput,
            PrivateMessageDeleteRequest, PrivateMessageKind, PrivateMessageRowState, ProofWrite,
            SignedIntroAction, decide_board_delete, decide_board_edit,
            decide_private_message_delete, hex_field,
        },
    },
};

#[derive(Clone, Copy)]
pub enum ReadKind {
    Comments,
    CommentCounts,
    Board,
    Personas,
    Responses,
    Mailbox,
    Polls,
}

fn period_at(now: i64) -> String {
    utc_date(now).format("%Y-%m-%d").to_string()
}

impl Community<'_> {
    fn proof_write(
        &mut self,
        write: &ProofWrite<'_>,
        authorize: impl FnOnce(i64) -> Result<()>,
        apply: impl FnOnce(&Transaction<'_>, &str, i64) -> Result<Value>,
    ) -> Result<PendingWrite<'_>> {
        let epoch = write.epoch.get();
        protocol::active_epoch(epoch, enrollment::active(self.db)?)?;
        let root = enrollment::sealed_root(self.db, epoch)?;
        let nullifier = write.verify(&root)?;
        let tx = immediate(self.db)?;
        // The nullifier and action either commit together or both roll back.
        protocol::active_epoch(epoch, enrollment::active(&tx)?)?;
        protocol::check_proof_root(&root, &enrollment::sealed_root(&tx, epoch)?)?;
        let inserted = tx.execute(
            "INSERT INTO nullifiers VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
            params![epoch, write.scope, nullifier],
        )?;
        if inserted == 0 {
            return Err(Rejection::new(409, "Already spent").into());
        }
        let committed_at = (self.clock)()?;
        if write
            .period
            .is_some_and(|period| period_at(committed_at) != period)
        {
            return Err(Rejection::new(409, "UTC period expired").into());
        }
        authorize(committed_at)?;
        let response = apply(&tx, &nullifier, committed_at)?;
        Ok(PendingWrite {
            transaction: tx,
            response,
            proof_at: Some(committed_at),
        })
    }

    pub fn encrypted_write(
        &mut self,
        kind: ObjectKind,
        body: &Value,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<()>,
    ) -> Result<PendingWrite<'_>> {
        let field = kind.id_field();
        let EncryptedWrite {
            id,
            envelope,
            options,
            tag,
            persona_pk_hash,
            edit_pubkey_hash,
            delete_pubkey_hash,
            proof,
        } = EncryptedWrite::parse(kind, body, &self.identity.deployment, &period_at(now))?;
        let epoch = proof.epoch.get();
        self.proof_write(&proof, authorize, |tx, _, created| {
            let policy = enrollment::posting_policy(tx)?;
            decide_post_attribution(policy, kind, persona_pk_hash.as_deref())?;
            if let Some(hash) = &persona_pk_hash {
                decide_persona_post(persona_status(tx, hash)?, persona_active(tx, epoch, hash)?)?;
            }
            let Envelope { ephem_pub, iv_hex, ciphertext_hex } = envelope;
            let inserted = match kind {
                ObjectKind::Board => tx.execute("INSERT INTO board_posts (post_id, epoch, iv_hex, ciphertext_hex, created_at, persona_pk_hash, edit_pubkey_hash) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    params![id, epoch, iv_hex, ciphertext_hex, created, persona_pk_hash, edit_pubkey_hash])?,
                ObjectKind::Comment => tx.execute("INSERT INTO board_comments (comment_id, epoch, thread_tag, iv_hex, ciphertext_hex, created_at, persona_pk_hash, edit_pubkey_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    params![id, epoch, tag, iv_hex, ciphertext_hex, created, persona_pk_hash, edit_pubkey_hash])?,
                ObjectKind::Response => tx.execute("INSERT INTO responses (response_id, epoch, ephem_pub, iv_hex, ciphertext_hex, created_at, delete_pubkey_hash) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    params![id, epoch, ephem_pub, iv_hex, ciphertext_hex, created, delete_pubkey_hash])?,
                ObjectKind::Mailbox => tx.execute("INSERT INTO mailbox (msg_id, epoch, tag_hex, ephem_pub, iv_hex, ciphertext_hex, created_at, delete_pubkey_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    params![id, epoch, tag, ephem_pub, iv_hex, ciphertext_hex, created, delete_pubkey_hash])?,
                ObjectKind::Poll => tx.execute("INSERT INTO polls (poll_id, epoch, option_count, iv_hex, ciphertext_hex, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    params![id, epoch, options, iv_hex, ciphertext_hex, created])?,
            };
            if inserted == 0 {
                return Err(Rejection::new(409, "Object ID already exists").into());
            }
            Ok(json!({field: id}))
        })
    }

    pub fn edit_board_post(&mut self, body: &Value, now: i64) -> Result<Value> {
        self.edit_board_item(BoardItemKind::Post, body, now)
    }

    pub fn edit_board_item(
        &mut self,
        kind: BoardItemKind,
        body: &Value,
        now: i64,
    ) -> Result<Value> {
        let request = BoardEditRequest::parse_kind(kind, body)?;
        let tx = immediate(self.db)?;
        // All authorization and the revision update share the write lock with hide/mute/cutover.
        let post = board_item(&tx, kind, request.post_id.as_str())?;
        decide_board_edit(BoardEditInput {
            deployment: &self.identity.deployment,
            active_epoch: enrollment::active(&tx)?,
            post: post.as_ref(),
            request: &request,
        })?;
        tx.execute(
            &format!("UPDATE {} SET iv_hex = ?, ciphertext_hex = ?, revision = ?, updated_at = ? WHERE {} = ?", board_table(kind), kind.id_field()),
            params![request.envelope.iv_hex, request.envelope.ciphertext_hex, request.revision().get(), now, request.post_id.as_str()],
        )?;
        tx.commit()?;
        Ok(
            json!({kind.id_field(): request.post_id.as_str(), "revision": request.revision().get(), "updated_at": now}),
        )
    }

    pub fn delete_board_post(&mut self, body: &Value) -> Result<Value> {
        self.delete_board_item(BoardItemKind::Post, body)
    }

    pub fn delete_board_item(&mut self, kind: BoardItemKind, body: &Value) -> Result<Value> {
        let request = BoardDeleteRequest::parse_kind(kind, body)?;
        let tx = immediate(self.db)?;
        let post = board_item(&tx, kind, request.post_id.as_str())?;
        match decide_board_delete(BoardDeleteInput {
            deployment: &self.identity.deployment,
            active_epoch: enrollment::active(&tx)?,
            post: post.as_ref(),
            request: &request,
        })? {
            BoardDeleteDecision::TransitionToHidden => {
                tx.execute(
                    &format!(
                        "UPDATE {} SET hidden = 1 WHERE {} = ?",
                        board_table(kind),
                        kind.id_field()
                    ),
                    [request.post_id.as_str()],
                )?;
            }
            BoardDeleteDecision::AlreadyHidden => {}
        }
        tx.commit()?;
        Ok(json!({kind.id_field(): request.post_id.as_str(), "deleted": true}))
    }

    pub fn delete_private_message(
        &mut self,
        kind: PrivateMessageKind,
        body: &Value,
    ) -> Result<Value> {
        let request = PrivateMessageDeleteRequest::parse(kind, body)?;
        let tx = immediate(self.db)?;
        let epoch_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM epochs WHERE epoch = ?)",
            [request.epoch.get()],
            |row| row.get(0),
        )?;
        let epoch_lookup = if epoch_exists {
            EpochLookup::Exists
        } else {
            EpochLookup::Missing
        };
        let row = private_message_row(&tx, kind, request.id)?;
        match decide_private_message_delete(PrivateMessageDeleteInput {
            deployment: &self.identity.deployment,
            epoch_lookup,
            row: row.as_ref(),
            request: &request,
        })? {
            PrivateMessageDeleteDecision::DeleteRow => {
                // Hard delete with PRAGMA secure_delete = ON wipes ciphertext bytes on disk.
                tx.execute(
                    &format!(
                        "DELETE FROM {} WHERE epoch = ? AND {} = ?",
                        private_message_table(kind),
                        kind.id_field()
                    ),
                    params![request.epoch.get(), request.id],
                )?;
            }
        }
        tx.commit()?;
        Ok(json!({kind.id_field(): request.id, "deleted": true}))
    }

    pub fn claim_persona(
        &mut self,
        body: &Value,
        _now: i64,
        authorize: impl FnOnce(i64) -> Result<()>,
    ) -> Result<PendingWrite<'_>> {
        let claim = PersonaClaim::parse(
            body,
            &self.identity.deployment,
            enrollment::active(self.db)?,
        )?;
        let hash = claim.persona_pk_hash.as_str();
        let handle = claim.handle_hash.as_str();
        let epoch = claim.proof.epoch.get();
        self.proof_write(&claim.proof, authorize, |tx, _, created| {
            if persona_status(tx, hash)?.is_some() {
                return Err(Rejection::new(409, "Persona already exists").into());
            }
            let taken: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM personas WHERE handle_hash = ?)",
                [handle], |r| r.get(0),
            )?;
            if taken {
                return Err(Rejection::new(409, "Handle already taken").into());
            }
            tx.execute(
                "INSERT INTO personas (persona_pk_hash, handle_hash, iv_hex, ciphertext_hex, created_at) VALUES (?, ?, ?, ?, ?)",
                params![hash, handle, claim.envelope.iv_hex, claim.envelope.ciphertext_hex, created],
            )?;
            tx.execute("INSERT INTO persona_epochs VALUES (?, ?)", params![epoch, hash])?;
            Ok(json!({"persona_pk_hash": hash, "status": "active"}))
        })
    }

    pub fn activate_persona(
        &mut self,
        body: &Value,
        authorize: impl FnOnce(i64) -> Result<()>,
    ) -> Result<PendingWrite<'_>> {
        let activation = PersonaActivation::parse(
            body,
            &self.identity.deployment,
            enrollment::active(self.db)?,
        )?;
        let hash = activation.persona_pk_hash.as_str();
        let epoch = activation.proof.epoch.get();
        decide_persona_activation(
            persona_status(self.db, hash)?,
            persona_active(self.db, epoch, hash)?,
        )?;
        self.proof_write(&activation.proof, authorize, |tx, _, _| {
            // Repeat under the write lock: burn/mute may have committed during proof verification.
            decide_persona_activation(persona_status(tx, hash)?, persona_active(tx, epoch, hash)?)?;
            tx.execute(
                "INSERT INTO persona_epochs VALUES (?, ?)",
                params![epoch, hash],
            )?;
            Ok(json!({"persona_pk_hash": hash, "status": "active"}))
        })
    }

    pub fn burn_persona(&mut self, body: &Value) -> Result<Value> {
        let burn = PersonaBurn::parse(body, &self.identity.deployment)?;
        let hash = burn.persona_pk_hash.as_str();
        let tx = immediate(self.db)?;
        match decide_persona_burn(persona_status(&tx, hash)?)? {
            PersonaBurnDecision::TransitionToBurned => {
                // Retain the record and handle reservation forever.
                tx.execute(
                    "UPDATE personas SET status = 'burned' WHERE persona_pk_hash = ?",
                    [hash],
                )?;
            }
            PersonaBurnDecision::AlreadyBurned => {}
        }
        tx.commit()?;
        Ok(json!({"persona_pk_hash": hash, "status": "burned"}))
    }

    pub fn mute_persona(&mut self, body: &Value) -> Result<Value> {
        let request = MutePersonaRequest::parse(body)?;
        let hash = request.persona_pk_hash.as_str();
        let tx = immediate(self.db)?;
        match decide_persona_mute(persona_status(&tx, hash)?)? {
            PersonaMuteDecision::TransitionToMuted => {
                tx.execute(
                    "UPDATE personas SET status = 'muted' WHERE persona_pk_hash = ?",
                    [hash],
                )?;
            }
            PersonaMuteDecision::AlreadyMuted => {}
        }
        tx.commit()?;
        Ok(json!({"persona_pk_hash": hash, "status": "muted"}))
    }

    pub fn unmute_persona(&mut self, body: &Value) -> Result<Value> {
        let request = MutePersonaRequest::parse(body)?;
        let hash = request.persona_pk_hash.as_str();
        let tx = immediate(self.db)?;
        match decide_persona_unmute(persona_status(&tx, hash)?)? {
            PersonaUnmuteDecision::TransitionToActive => {
                tx.execute(
                    "UPDATE personas SET status = 'active' WHERE persona_pk_hash = ?",
                    [hash],
                )?;
            }
            PersonaUnmuteDecision::AlreadyActive => {}
        }
        tx.commit()?;
        Ok(json!({"persona_pk_hash": hash, "status": "active"}))
    }

    pub fn update_policy(&mut self, body: &Value) -> Result<Value> {
        let request = PostingPolicyRequest::parse(body)?;
        let tx = immediate(self.db)?;
        set_setting(&tx, "posting_policy", request.posting_policy.as_str())?;
        tx.commit()?;
        Ok(json!({"posting_policy": request.posting_policy.as_str()}))
    }

    pub fn poll_vote(
        &mut self,
        body: &Value,
        authorize: impl FnOnce(i64) -> Result<()>,
    ) -> Result<PendingWrite<'_>> {
        let vote = PollVote::parse(body, enrollment::active(self.db)?)?;
        let PollVote {
            epoch,
            poll,
            option,
            ..
        } = vote;
        let epoch = epoch.get();
        let options: i64 = self
            .db
            .query_row(
                "SELECT option_count FROM polls WHERE epoch = ? AND poll_id = ?",
                params![epoch, poll],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Rejection::new(404, "Poll not found"))?;
        let write = vote.proof(&self.identity.deployment, options)?;
        self.proof_write(&write, authorize, |tx, nullifier, _| {
            tx.execute(
                "INSERT INTO votes VALUES (?, ?, ?, ?)",
                params![epoch, poll, nullifier, option],
            )?;
            Ok(json!({"poll_id": poll}))
        })
    }

    pub fn intro_deposit(
        &mut self,
        body: &Value,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<()>,
    ) -> Result<PendingWrite<'_>> {
        let (deposit, proof) = IntroDeposit::parse(
            body,
            &self.identity.deployment,
            enrollment::active(self.db)?,
            &period_at(now),
        )?;
        self.proof_write(&proof, authorize, |tx, _, created| {
            save_deposit(tx, &deposit, created)
        })
    }

    pub fn intro_action(&mut self, body: &Value, action: IntroAction) -> Result<Value> {
        let action = SignedIntroAction::parse(body, action)?;
        let hid = action.hid;
        let tx = immediate(self.db)?;
        let row = action.apply(
            &self.identity.deployment,
            get_intro(&tx, action.epoch.get(), hid)?,
        )?;
        let [req, resp] = &row.parties;
        tx.execute("UPDATE intros SET req_accepted = ?, resp_accepted = ?, committed = ?, req_acked = ?, resp_acked = ?,
            req_ephem_pub = ?, req_iv_hex = ?, req_ciphertext_hex = ?, resp_ephem_pub = ?, resp_iv_hex = ?, resp_ciphertext_hex = ? WHERE hid = ?",
            params![req.accepted, resp.accepted, row.committed, req.acked, resp.acked,
                req.package.as_ref().and_then(|p| p.ephem_pub.as_ref()), req.package.as_ref().map(|p| &p.iv_hex), req.package.as_ref().map(|p| &p.ciphertext_hex),
                resp.package.as_ref().and_then(|p| p.ephem_pub.as_ref()), resp.package.as_ref().map(|p| &p.iv_hex), resp.package.as_ref().map(|p| &p.ciphertext_hex), hid])?;
        tx.commit()?;
        Ok(protocol::format_intro_status(&row))
    }

    pub fn intro_status(
        &self,
        epoch: i64,
        hid: &str,
        header: ReadTokenHeader<'_>,
    ) -> Result<Value> {
        // Authenticate before looking up the introduction to avoid an existence oracle.
        authorize_read(self.db, epoch, header)?;
        enrollment::get_epoch(self.db, epoch)?;
        let row =
            get_intro(self.db, epoch, hid)?.ok_or(Rejection::new(404, "Introduction not found"))?;
        Ok(protocol::format_intro_status(&row))
    }

    pub fn read_community(
        &mut self,
        kind: ReadKind,
        epoch: i64,
        tag: Option<&str>,
        header: ReadTokenHeader<'_>,
    ) -> Result<Value> {
        let tx = self.db.transaction()?;
        authorize_read(&tx, epoch, header)?;
        enrollment::get_epoch(&tx, epoch)?;
        if matches!(kind, ReadKind::CommentCounts) {
            let rows = read_objects(
                &tx,
                "SELECT json_object('tag', thread_tag, 'count', count(*)) FROM board_comments WHERE epoch = ? AND hidden = 0 GROUP BY thread_tag",
                [epoch],
            )?;
            let counts = rows
                .into_iter()
                .map(|row| {
                    (
                        row["tag"].as_str().expect("stored thread tag").to_owned(),
                        row["count"].clone(),
                    )
                })
                .collect::<serde_json::Map<_, _>>();
            tx.commit()?;
            return Ok(Value::Object(counts));
        }
        let rows = match kind {
            ReadKind::Comments => read_comments(&tx, epoch, tag)?,
            ReadKind::CommentCounts => unreachable!("counts returned above"),
            ReadKind::Board => read_objects(&tx, "SELECT json_object('post_id', post_id, 'epoch', epoch, 'iv_hex', iv_hex,
                'ciphertext_hex', ciphertext_hex, 'created_at', created_at, 'persona_pk_hash', persona_pk_hash, 'edit_pubkey_hash', edit_pubkey_hash, 'revision', revision, 'updated_at', updated_at) FROM board_posts WHERE epoch = ? AND hidden = 0 ORDER BY created_at DESC, post_id", [epoch])?,
            ReadKind::Responses => read_objects(&tx, "SELECT json_object('response_id', response_id, 'epoch', epoch, 'ephem_pub', ephem_pub,
                'iv_hex', iv_hex, 'ciphertext_hex', ciphertext_hex, 'created_at', created_at, 'delete_pubkey_hash', delete_pubkey_hash) FROM responses WHERE epoch = ? ORDER BY created_at DESC, response_id", [epoch])?,
            ReadKind::Personas => read_objects(&tx, "SELECT json_object(
                'persona_pk_hash', p.persona_pk_hash, 'handle_hash', handle_hash, 'status', status,
                'iv_hex', iv_hex, 'ciphertext_hex', ciphertext_hex, 'created_at', created_at,
                'active_in_epoch', EXISTS(SELECT 1 FROM persona_epochs e WHERE e.epoch = ?1 AND e.persona_pk_hash = p.persona_pk_hash))
                FROM personas p
                WHERE EXISTS(SELECT 1 FROM persona_epochs e WHERE e.epoch <= ?1 AND e.persona_pk_hash = p.persona_pk_hash)
                ORDER BY created_at ASC, persona_pk_hash ASC", [epoch])?,
            ReadKind::Mailbox => read_mailbox(&tx, epoch, tag)?,
            ReadKind::Polls => read_polls(&tx, epoch)?,
        };
        tx.commit()?;
        Ok(Value::Array(rows))
    }

    pub fn hide(&mut self, body: &Value) -> Result<Value> {
        protocol::fields(body, &["epoch", "object_type", "object_id"], &[])?;
        let epoch = protocol::epoch(&body["epoch"])?.get();
        let kind = ModeratedObject::parse(&body["object_type"])?;
        let sql = match kind {
            ModeratedObject::BoardPost => {
                "UPDATE board_posts SET hidden = 1 WHERE epoch = ? AND post_id = ?"
            }
            ModeratedObject::BoardComment => {
                "UPDATE board_comments SET hidden = 1 WHERE epoch = ? AND comment_id = ?"
            }
            ModeratedObject::Poll => "UPDATE polls SET hidden = 1 WHERE epoch = ? AND poll_id = ?",
        };
        let id = hex_field(&body["object_id"], 16, "Invalid object ID")?;
        let tx = immediate(self.db)?;
        if tx.execute(sql, params![epoch, id])? == 0 {
            return Err(Rejection::new(404, "Object not found").into());
        }
        tx.commit()?;
        Ok(json!({"epoch": epoch, "object_type": kind.label(), "object_id": id, "hidden": true}))
    }
}

fn save_deposit(db: &Connection, deposit: &IntroDeposit<'_>, now: i64) -> Result<Value> {
    protocol::active_epoch(deposit.epoch.get(), enrollment::active(db)?)?;
    let current = get_intro(db, deposit.epoch.get(), deposit.hid)?;
    match protocol::decide_intro_deposit(
        current.as_ref(),
        deposit.role,
        deposit.keys,
        &deposit.hash,
    )? {
        Deposit::Noop => {
            return Ok(protocol::format_intro_status(
                &current.context("existing deposit")?,
            ));
        }
        Deposit::Insert => {
            let inserted = db.execute("INSERT INTO intros (hid, epoch, req_sig_pub, resp_sig_pub, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    params![deposit.hid, deposit.epoch.get(), deposit.keys[0], deposit.keys[1], now])?;
            if inserted == 0 {
                return Err(Rejection::new(409, "Introduction ID already exists").into());
            }
        }
        Deposit::Update => (),
    }
    let sql = match deposit.role {
        Role::Requester => {
            "UPDATE intros SET req_ephem_pub = ?, req_iv_hex = ?, req_ciphertext_hex = ?, req_pkg_hash = ? WHERE hid = ?"
        }
        Role::Responder => {
            "UPDATE intros SET resp_ephem_pub = ?, resp_iv_hex = ?, resp_ciphertext_hex = ?, resp_pkg_hash = ? WHERE hid = ?"
        }
    };
    db.execute(
        sql,
        params![
            deposit.envelope.ephem_pub,
            deposit.envelope.iv_hex,
            deposit.envelope.ciphertext_hex,
            deposit.hash,
            deposit.hid
        ],
    )?;
    Ok(protocol::format_intro_status(
        &get_intro(db, deposit.epoch.get(), deposit.hid)?
            .context("missing deposited introduction")?,
    ))
}

fn intro_party(row: &Row<'_>, prefix: &str) -> rusqlite::Result<IntroParty> {
    let column = |suffix: &str| format!("{prefix}_{suffix}");
    let ciphertext_hex: Option<String> = row.get(column("ciphertext_hex").as_str())?;
    let package = if let Some(ciphertext_hex) = ciphertext_hex {
        Some(Envelope {
            ephem_pub: row.get(column("ephem_pub").as_str())?,
            iv_hex: row.get(column("iv_hex").as_str())?,
            ciphertext_hex,
        })
    } else {
        None
    };
    Ok(IntroParty {
        public_key: row.get(column("sig_pub").as_str())?,
        package,
        hash: row.get(column("pkg_hash").as_str())?,
        accepted: row.get(column("accepted").as_str())?,
        acked: row.get(column("acked").as_str())?,
    })
}

fn get_intro(db: &Connection, epoch: i64, hid: &str) -> Result<Option<Intro>> {
    Ok(db
        .query_row(
            "SELECT * FROM intros WHERE epoch = ? AND hid = ?",
            params![epoch, hid],
            |r| {
                Ok(Intro {
                    hid: r.get("hid")?,
                    epoch: r.get("epoch")?,
                    committed: r.get("committed")?,
                    parties: [intro_party(r, "req")?, intro_party(r, "resp")?],
                })
            },
        )
        .optional()?)
}

fn read_objects(db: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<Vec<Value>> {
    let mut stmt = db.prepare(sql)?;
    let rows = stmt.query_map(params, |r| r.get::<_, String>(0))?;
    rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
}

fn read_mailbox(db: &Connection, epoch: i64, tag: Option<&str>) -> Result<Vec<Value>> {
    const SELECT: &str = "SELECT json_object('msg_id', msg_id, 'epoch', epoch, 'tag_hex', tag_hex, 'ephem_pub', ephem_pub,
         'iv_hex', iv_hex, 'ciphertext_hex', ciphertext_hex, 'created_at', created_at, 'delete_pubkey_hash', delete_pubkey_hash) FROM mailbox WHERE epoch = ?";
    if let Some(tag) = tag {
        return read_objects(
            db,
            &format!("{SELECT} AND tag_hex = ? ORDER BY created_at DESC, msg_id"),
            params![epoch, tag],
        );
    }
    read_objects(
        db,
        &format!("{SELECT} ORDER BY created_at DESC, msg_id"),
        [epoch],
    )
}

fn read_polls(db: &Connection, epoch: i64) -> Result<Vec<Value>> {
    let polls = read_objects(db, "SELECT json_object('poll_id', poll_id, 'epoch', epoch, 'option_count', option_count,
        'iv_hex', iv_hex, 'ciphertext_hex', ciphertext_hex, 'created_at', created_at) FROM polls WHERE epoch = ? AND hidden = 0 ORDER BY created_at DESC, poll_id", [epoch])?;
    let mut stmt = db.prepare("SELECT poll_id, option_index, count(*) FROM votes WHERE epoch = ? GROUP BY poll_id, option_index")?;
    let votes = stmt
        .query_map([epoch], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(protocol::aggregate_poll_tallies(polls, &votes))
}

fn authorize_read(db: &Connection, epoch: i64, header: ReadTokenHeader<'_>) -> Result<()> {
    let pinned = enrollment::read_token_hash(db, epoch)?;
    Ok(protocol::verify_read_token(header, pinned.as_deref())?)
}

fn persona_status(db: &Connection, hash: &str) -> Result<Option<PersonaStatus>> {
    let raw: Option<String> = db
        .query_row(
            "SELECT status FROM personas WHERE persona_pk_hash = ?",
            [hash],
            |r| r.get(0),
        )
        .optional()?;
    Ok(raw.as_deref().map(PersonaStatus::parse).transpose()?)
}

fn persona_active(db: &Connection, epoch: i64, hash: &str) -> Result<EpochPresence> {
    let active: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM persona_epochs WHERE epoch = ? AND persona_pk_hash = ?)",
        params![epoch, hash],
        |r| r.get(0),
    )?;
    Ok(if active {
        EpochPresence::ActiveInEpoch
    } else {
        EpochPresence::InactiveInEpoch
    })
}

fn board_item(
    db: &Connection,
    kind: BoardItemKind,
    post_id: &str,
) -> Result<Option<BoardPostState>> {
    let row = db
        .query_row(
            &format!(
                "SELECT epoch, hidden, edit_pubkey_hash, revision, persona_pk_hash FROM {} WHERE {} = ?",
                board_table(kind),
                kind.id_field()
            ),
            [post_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, bool>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((epoch, hidden, key, revision, hash)) = row else {
        return Ok(None);
    };
    let persona = hash
        .map(|hash| -> Result<_> {
            Ok(BoardPersonaState {
                status: persona_status(db, &hash)?,
                presence: persona_active(db, epoch, &hash)?,
            })
        })
        .transpose()?;
    Ok(Some(BoardPostState {
        epoch: protocol::EpochNumber::new(epoch)?,
        visibility: if hidden {
            PostVisibility::Hidden
        } else {
            PostVisibility::Visible
        },
        edit_pubkey_hash: key.map(|key| key.parse()).transpose()?,
        revision: BoardRevision::new(revision)?,
        persona,
    }))
}

const fn board_table(kind: BoardItemKind) -> &'static str {
    match kind {
        BoardItemKind::Post => "board_posts",
        BoardItemKind::Comment => "board_comments",
    }
}

const fn private_message_table(kind: PrivateMessageKind) -> &'static str {
    match kind {
        PrivateMessageKind::Response => "responses",
        PrivateMessageKind::Mailbox => "mailbox",
    }
}

fn private_message_row(
    db: &Connection,
    kind: PrivateMessageKind,
    id: &str,
) -> Result<Option<PrivateMessageRowState>> {
    let row = db
        .query_row(
            &format!(
                "SELECT epoch, delete_pubkey_hash FROM {} WHERE {} = ?",
                private_message_table(kind),
                kind.id_field()
            ),
            [id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .optional()?;
    let Some((epoch, delete_hash)) = row else {
        return Ok(None);
    };
    Ok(Some(PrivateMessageRowState {
        epoch: protocol::EpochNumber::new(epoch)?,
        delete_pubkey_hash: delete_hash
            .as_deref()
            .map(EditPubKeyHash::parse)
            .transpose()?,
    }))
}

fn read_comments(db: &Connection, epoch: i64, tag: Option<&str>) -> Result<Vec<Value>> {
    const SELECT: &str = "SELECT json_object('comment_id', comment_id, 'thread_tag', thread_tag,
        'epoch', epoch, 'iv_hex', iv_hex, 'ciphertext_hex', ciphertext_hex, 'created_at', created_at,
        'persona_pk_hash', persona_pk_hash, 'edit_pubkey_hash', edit_pubkey_hash, 'revision', revision,
        'updated_at', updated_at) FROM board_comments WHERE epoch = ? AND hidden = 0";
    if let Some(tag) = tag {
        return read_objects(
            db,
            &format!("{SELECT} AND thread_tag = ? ORDER BY created_at, comment_id"),
            params![epoch, tag],
        );
    }
    read_objects(
        db,
        &format!("{SELECT} ORDER BY created_at, comment_id"),
        [epoch],
    )
}
