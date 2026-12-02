use serde_json::{Value, json};

use crate::{
    Rejection,
    crypto::{digest, hash_value, is_hex, verify_value},
    groth16,
    protocol::{
        self, Envelope, EnvelopeKind, EpochNumber, Intro, IntroAction, RateLimitKind, Role,
    },
};

const CONTACT_SIZE: usize = 1024;
pub const TAG_BYTES: usize = 32;

#[derive(Clone, Copy)]
pub enum ObjectKind {
    Board,
    Response,
    Mailbox,
    Poll,
}

impl ObjectKind {
    pub const fn id_field(self) -> &'static str {
        match self {
            Self::Board => "post_id",
            Self::Response => "response_id",
            Self::Mailbox => "msg_id",
            Self::Poll => "poll_id",
        }
    }

    const fn budget(self) -> RateLimitKind {
        match self {
            Self::Board => RateLimitKind::Request,
            Self::Response => RateLimitKind::Respond,
            Self::Mailbox => RateLimitKind::Post,
            Self::Poll => RateLimitKind::PollCreate,
        }
    }

    const fn padded_size(self) -> usize {
        match self {
            Self::Board => 4096,
            Self::Response => 1024,
            Self::Mailbox | Self::Poll => 2048,
        }
    }

    const fn extra_fields(self) -> &'static [&'static str] {
        match self {
            Self::Board => &[],
            Self::Response => &["ephem_pub"],
            Self::Mailbox => &["tag_hex", "ephem_pub"],
            Self::Poll => &["option_count"],
        }
    }
}

pub struct ProofWrite<'a> {
    pub epoch: EpochNumber,
    proof: &'a Value,
    pub scope: String,
    message: String,
    pub period: Option<&'a str>,
}

impl<'a> ProofWrite<'a> {
    pub const fn new(epoch: EpochNumber, proof: &'a Value, scope: String, message: String) -> Self {
        Self {
            epoch,
            proof,
            scope,
            message,
            period: None,
        }
    }

    fn rate_limited(
        body: &'a Value,
        deployment: &str,
        budget: RateLimitKind,
        epoch: EpochNumber,
        digest: &str,
        period: &str,
    ) -> Result<Self, Rejection> {
        let (scope, message) =
            protocol::rate_limit(body, deployment, budget, epoch, period, digest)?;
        Ok(Self {
            epoch,
            proof: &body["proof"],
            scope,
            message,
            period: body["period"].as_str(),
        })
    }

    pub fn verify(&self, sealed_root: &str) -> Result<String, Rejection> {
        let statement = protocol::validate_proof_statement(
            self.proof,
            sealed_root,
            &self.scope,
            &self.message,
        )?;
        if !groth16::verify(
            statement.root,
            statement.nullifier,
            &self.message,
            &self.scope,
            statement.points,
        ) {
            return Err(Rejection::new(403, "Invalid Semaphore proof"));
        }
        Ok(protocol::nullifier_text(statement.nullifier))
    }
}

pub struct EncryptedWrite<'a> {
    pub id: &'a str,
    pub envelope: Envelope,
    pub options: Option<i64>,
    pub tag: Option<&'a str>,
    pub persona_pk_hash: Option<String>,
    pub proof: ProofWrite<'a>,
}

impl<'a> EncryptedWrite<'a> {
    pub fn parse(
        kind: ObjectKind,
        body: &'a Value,
        deployment: &str,
        period: &str,
    ) -> Result<Self, Rejection> {
        let field = kind.id_field();
        let mut required = vec![
            "epoch",
            "period",
            "slot",
            "proof",
            field,
            "iv_hex",
            "ciphertext_hex",
        ];
        required.extend_from_slice(kind.extra_fields());
        let optional: &[&str] = match kind {
            ObjectKind::Board => &["persona_pk", "persona_sig"],
            ObjectKind::Response | ObjectKind::Mailbox | ObjectKind::Poll => &[],
        };
        protocol::fields(body, &required, optional)?;
        let id = hex_field(&body[field], 16, "Invalid object ID")?;
        let epoch = write_epoch(body)?;
        let envelope_kind = match kind {
            ObjectKind::Response | ObjectKind::Mailbox => EnvelopeKind::Ephemeral,
            ObjectKind::Board | ObjectKind::Poll => EnvelopeKind::Symmetric,
        };
        let envelope = protocol::validate_envelope(body, kind.padded_size(), envelope_kind)?;
        let options = if matches!(kind, ObjectKind::Poll) {
            Some(
                protocol::integer(&body["option_count"])
                    .filter(|n| (2..=10).contains(n))
                    .ok_or(Rejection::bad("Invalid poll option count"))?,
            )
        } else {
            None
        };
        let tag = if matches!(kind, ObjectKind::Mailbox) {
            Some(hex_field(
                &body["tag_hex"],
                TAG_BYTES,
                "Invalid mailbox tag",
            )?)
        } else {
            None
        };
        let payload_digest = if let Some(tag) = tag {
            // Bind the addressing metadata and ciphertext together in the proof message.
            hash_value(&json!([
                "intro-mailbox-v1",
                id,
                tag,
                envelope.ephem_pub,
                envelope.iv_hex,
                envelope.ciphertext_hex
            ]))
        } else {
            digest(&hex::decode(&envelope.ciphertext_hex).expect("validated ciphertext hex"))
        };
        let persona = if matches!(kind, ObjectKind::Board) {
            protocol::persona::verify_board_persona(body, deployment, epoch, id, &payload_digest)?
        } else {
            None
        };
        let payload_digest = match &persona {
            Some(hash) => {
                protocol::persona::board_persona_payload_digest(id, hash, &payload_digest)
            }
            None => payload_digest,
        };
        let proof = ProofWrite::rate_limited(
            body,
            deployment,
            kind.budget(),
            epoch,
            &payload_digest,
            period,
        )?;
        Ok(Self {
            id,
            envelope,
            options,
            tag,
            persona_pk_hash: persona.map(|hash| hash.as_str().to_owned()),
            proof,
        })
    }
}

pub struct PollVote<'a> {
    pub epoch: EpochNumber,
    pub poll: &'a str,
    pub option: i64,
    proof: &'a Value,
}

impl<'a> PollVote<'a> {
    pub fn parse(body: &'a Value, active: Option<i64>) -> Result<Self, Rejection> {
        protocol::fields(body, &["epoch", "poll_id", "option_index", "proof"], &[])?;
        let epoch = write_epoch(body)?;
        protocol::active_epoch(epoch.get(), active)?;
        let poll = hex_field(&body["poll_id"], 16, "Invalid vote encoding")?;
        let option = protocol::integer(&body["option_index"])
            .ok_or(Rejection::bad("Invalid vote encoding"))?;
        Ok(Self {
            epoch,
            poll,
            option,
            proof: &body["proof"],
        })
    }

    pub fn proof(&self, deployment: &str, options: i64) -> Result<ProofWrite<'a>, Rejection> {
        if !(0..options).contains(&self.option) {
            return Err(Rejection::bad("Poll option is out of range"));
        }
        let epoch = self.epoch.get().to_string();
        let poll = self.poll;
        Ok(ProofWrite {
            epoch: self.epoch,
            proof: self.proof,
            period: None,
            scope: protocol::signal(&json!(["intro-poll-v1", deployment, epoch, poll])),
            message: protocol::signal(&json!([
                "intro-vote-v1",
                deployment,
                epoch,
                poll,
                self.option.to_string()
            ])),
        })
    }
}

pub struct IntroDeposit<'a> {
    pub epoch: EpochNumber,
    pub hid: &'a str,
    pub role: Role,
    pub keys: [&'a str; 2],
    pub hash: String,
    pub envelope: Envelope,
}

impl<'a> IntroDeposit<'a> {
    pub fn parse(
        body: &'a Value,
        deployment: &str,
        active: Option<i64>,
        period: &str,
    ) -> Result<(Self, Option<ProofWrite<'a>>), Rejection> {
        let mut required = vec![
            "epoch",
            "hid",
            "role",
            "signature",
            "req_sig_pub",
            "resp_sig_pub",
            "pkg_hash",
            "ephem_pub",
            "iv_hex",
            "ciphertext_hex",
        ];
        if body["role"] == "responder" {
            required.extend(["period", "slot", "proof"]);
        }
        protocol::fields(body, &required, &[])?;
        let epoch = write_epoch(body)?;
        protocol::active_epoch(epoch.get(), active)?;
        let envelope = protocol::validate_envelope(body, CONTACT_SIZE, EnvelopeKind::Ephemeral)?;
        let hid = hex_field(&body["hid"], 32, "Invalid introduction")?;
        let role = Role::parse(&body["role"])?;
        let hash = protocol::package_hash(&envelope);
        if body["pkg_hash"] != hash {
            return Err(Rejection::bad("Package hash does not match"));
        }
        let keys = [
            body["req_sig_pub"].as_str().unwrap_or_default(),
            body["resp_sig_pub"].as_str().unwrap_or_default(),
        ];
        let own = keys[role.index()];
        let payload = json!([
            "intro-deposit-v1",
            deployment,
            epoch.get().to_string(),
            hid,
            role.label(),
            own,
            hash
        ]);
        if !verify_value(
            own,
            &payload,
            body["signature"].as_str().unwrap_or_default(),
        ) {
            return Err(Rejection::new(403, "Invalid deposit signature"));
        }
        let deposit = IntroDeposit {
            epoch,
            hid,
            role,
            keys,
            hash,
            envelope,
        };
        let proof = if role == Role::Responder {
            let digest = hash_value(&json!([hid, deposit.hash]));
            Some(ProofWrite::rate_limited(
                body,
                deployment,
                RateLimitKind::Enter,
                epoch,
                &digest,
                period,
            )?)
        } else {
            None
        };
        Ok((deposit, proof))
    }
}

pub struct SignedIntroAction<'a> {
    pub epoch: EpochNumber,
    pub hid: &'a str,
    role: Role,
    signature: &'a str,
    action: IntroAction,
}

impl<'a> SignedIntroAction<'a> {
    pub fn parse(body: &'a Value, action: IntroAction) -> Result<Self, Rejection> {
        protocol::fields(body, &["epoch", "hid", "role", "signature"], &[])?;
        let epoch =
            protocol::epoch(&body["epoch"]).map_err(|_| Rejection::bad("Invalid introduction"))?;
        let hid = hex_field(&body["hid"], 32, "Invalid introduction")?;
        let role = Role::parse(&body["role"])?;
        let signature = body["signature"].as_str().unwrap_or_default();
        Ok(Self {
            epoch,
            hid,
            role,
            signature,
            action,
        })
    }

    pub fn apply(&self, deployment: &str, row: Option<Intro>) -> Result<Intro, Rejection> {
        protocol::decide_intro_action(row, self.role, self.action, |row| {
            let payload = protocol::intro_action_payload(deployment, self.role, self.action, row);
            verify_value(
                &row.parties[self.role.index()].public_key,
                &payload,
                self.signature,
            )
        })
    }
}

pub fn hex_field<'a>(
    value: &'a Value,
    size: usize,
    error: &'static str,
) -> Result<&'a str, Rejection> {
    value
        .as_str()
        .filter(|v| is_hex(v, size))
        .ok_or_else(|| Rejection::bad(error))
}

fn write_epoch(body: &Value) -> Result<EpochNumber, Rejection> {
    protocol::epoch(&body["epoch"]).map_err(|_| Rejection::new(409, "Epoch is not active"))
}
