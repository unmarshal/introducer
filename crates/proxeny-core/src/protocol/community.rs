use std::str::FromStr;

use serde_json::{Value, json};

use crate::{
    Rejection,
    crypto::{Ed25519PubKey, digest, hash_value, is_hex, unhex, valid_public_key, verify_value},
    groth16,
    protocol::{
        self, Envelope, EnvelopeKind, EpochNumber, Intro, IntroAction, RateLimitKind, Role,
    },
};

const CONTACT_SIZE: usize = 1024;
pub const TAG_BYTES: usize = 32;

#[derive(Clone, Copy)]
pub enum ObjectKind {
    Comment,
    Board,
    Response,
    Mailbox,
    Poll,
}

impl ObjectKind {
    pub const fn id_field(self) -> &'static str {
        match self {
            Self::Comment => "comment_id",
            Self::Board => "post_id",
            Self::Response => "response_id",
            Self::Mailbox => "msg_id",
            Self::Poll => "poll_id",
        }
    }

    const fn budget(self) -> RateLimitKind {
        match self {
            Self::Comment => RateLimitKind::Comment,
            Self::Board => RateLimitKind::Request,
            Self::Response => RateLimitKind::Respond,
            Self::Mailbox => RateLimitKind::Post,
            Self::Poll => RateLimitKind::PollCreate,
        }
    }

    const fn allowed_padded_sizes(self) -> &'static [usize] {
        match self {
            Self::Board => &[4096, 8192],
            Self::Response => &[1024, 4096],
            Self::Mailbox => &[2048, 4096],
            Self::Comment | Self::Poll => &[2048],
        }
    }

    const fn extra_fields(self) -> &'static [&'static str] {
        match self {
            Self::Comment => &["thread_tag"],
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
    pub edit_pubkey_hash: Option<String>,
    pub delete_pubkey_hash: Option<String>,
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
            ObjectKind::Board | ObjectKind::Comment => {
                &["persona_pk", "persona_sig", "edit_pubkey_hash"]
            }
            ObjectKind::Response | ObjectKind::Mailbox => &["delete_pubkey_hash"],
            ObjectKind::Poll => &[],
        };
        protocol::fields(body, &required, optional)?;
        let id = hex_field(&body[field], 16, "Invalid object ID")?;
        let epoch = write_epoch(body)?;
        let envelope_kind = match kind {
            ObjectKind::Response | ObjectKind::Mailbox => EnvelopeKind::Ephemeral,
            ObjectKind::Board | ObjectKind::Comment | ObjectKind::Poll => EnvelopeKind::Symmetric,
        };
        let envelope =
            protocol::validate_envelope(body, kind.allowed_padded_sizes(), envelope_kind)?;
        let options = if matches!(kind, ObjectKind::Poll) {
            Some(
                protocol::integer(&body["option_count"])
                    .filter(|n| (2..=10).contains(n))
                    .ok_or(Rejection::bad("Invalid poll option count"))?,
            )
        } else {
            None
        };
        let tag = if matches!(kind, ObjectKind::Comment) {
            Some(hex_field(
                &body["thread_tag"],
                TAG_BYTES,
                "Invalid thread tag",
            )?)
        } else if matches!(kind, ObjectKind::Mailbox) {
            Some(hex_field(
                &body["tag_hex"],
                TAG_BYTES,
                "Invalid mailbox tag",
            )?)
        } else {
            None
        };
        let edit_pubkey_hash = body
            .get("edit_pubkey_hash")
            .map(EditPubKeyHash::parse_value)
            .transpose()?;
        let delete_pubkey_hash = body
            .get("delete_pubkey_hash")
            .map(EditPubKeyHash::parse_value)
            .transpose()?;
        let ciphertext_digest =
            digest(&hex::decode(&envelope.ciphertext_hex).expect("validated ciphertext hex"));
        let base_digest = match kind {
            ObjectKind::Comment => {
                let value = match &edit_pubkey_hash {
                    Some(hash) => json!([
                        "intro-comment-v3",
                        id,
                        tag,
                        envelope.iv_hex,
                        envelope.ciphertext_hex,
                        hash.as_str()
                    ]),
                    None => json!([
                        "intro-comment-v1",
                        id,
                        tag,
                        envelope.iv_hex,
                        envelope.ciphertext_hex
                    ]),
                };
                hash_value(&value)
            }
            ObjectKind::Mailbox => {
                // Bind the addressing metadata, ciphertext, and optional delete key hash in the proof message.
                let mailbox_tag = tag.expect("mailbox tag validated above");
                match &delete_pubkey_hash {
                    Some(hash) => hash_value(&json!([
                        "intro-mailbox-v2",
                        id,
                        mailbox_tag,
                        envelope.ephem_pub,
                        envelope.iv_hex,
                        envelope.ciphertext_hex,
                        hash.as_str()
                    ])),
                    None => hash_value(&json!([
                        "intro-mailbox-v1",
                        id,
                        mailbox_tag,
                        envelope.ephem_pub,
                        envelope.iv_hex,
                        envelope.ciphertext_hex
                    ])),
                }
            }
            ObjectKind::Response => match &delete_pubkey_hash {
                Some(hash) => hash_value(&json!([
                    "proxeny-response-v2",
                    id,
                    hash.as_str(),
                    ciphertext_digest
                ])),
                None => ciphertext_digest.clone(),
            },
            ObjectKind::Board | ObjectKind::Poll => ciphertext_digest.clone(),
        };
        let persona = if matches!(kind, ObjectKind::Comment) {
            protocol::persona::verify_comment_persona(
                body,
                deployment,
                epoch,
                id,
                &ciphertext_digest,
            )?
        } else if matches!(kind, ObjectKind::Board) {
            protocol::persona::verify_board_persona(body, deployment, epoch, id, &base_digest)?
        } else {
            None
        };
        let payload_digest = if matches!(kind, ObjectKind::Board) {
            match (&persona, &edit_pubkey_hash) {
                (Some(persona_hash), Some(edit_hash)) => hash_value(&json!([
                    "proxeny-board-post-v3",
                    id,
                    persona_hash.as_str(),
                    edit_hash.as_str(),
                    base_digest
                ])),
                (None, Some(edit_hash)) => hash_value(&json!([
                    "proxeny-board-anon-v3",
                    id,
                    edit_hash.as_str(),
                    base_digest
                ])),
                (Some(hash), None) => {
                    protocol::persona::board_persona_payload_digest(id, hash, &base_digest)
                }
                (None, None) => base_digest,
            }
        } else {
            base_digest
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
            edit_pubkey_hash: edit_pubkey_hash.map(|hash| hash.as_str().to_owned()),
            delete_pubkey_hash: delete_pubkey_hash.map(|hash| hash.as_str().to_owned()),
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

pub fn intro_hid_v2(
    deployment: &str,
    epoch: EpochNumber,
    intro_salt: &str,
    req_sig_pub: &str,
    resp_sig_pub: &str,
) -> String {
    hash_value(&json!([
        "intro-hid-v2",
        deployment,
        epoch.get().to_string(),
        intro_salt,
        req_sig_pub,
        resp_sig_pub
    ]))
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
    ) -> Result<(Self, ProofWrite<'a>), Rejection> {
        // Both requester and responder deposits require a rate-limited membership proof
        // (closing unauthenticated storage exhaustion) and bind `hid` to both signing keys
        // via `intro-hid-v2` (preventing targeted first-writer-wins poisoning).
        protocol::fields(
            body,
            &[
                "epoch",
                "hid",
                "intro_salt",
                "role",
                "signature",
                "req_sig_pub",
                "resp_sig_pub",
                "pkg_hash",
                "ephem_pub",
                "iv_hex",
                "ciphertext_hex",
                "period",
                "slot",
                "proof",
            ],
            &[],
        )?;
        let epoch = write_epoch(body)?;
        protocol::active_epoch(epoch.get(), active)?;
        let envelope = protocol::validate_envelope(body, &[CONTACT_SIZE], EnvelopeKind::Ephemeral)?;
        let hid = hex_field(&body["hid"], 32, "Invalid introduction")?;
        let intro_salt = hex_field(&body["intro_salt"], 32, "Invalid introduction salt")?;
        let role = Role::parse(&body["role"])?;
        let hash = protocol::package_hash(&envelope);
        if body["pkg_hash"] != hash {
            return Err(Rejection::bad("Package hash does not match"));
        }
        let keys = [
            body["req_sig_pub"].as_str().unwrap_or_default(),
            body["resp_sig_pub"].as_str().unwrap_or_default(),
        ];
        if !valid_public_key(keys[0]) || !valid_public_key(keys[1]) || keys[0] == keys[1] {
            return Err(Rejection::bad("Invalid introduction keys"));
        }
        if hid != intro_hid_v2(deployment, epoch, intro_salt, keys[0], keys[1]) {
            return Err(Rejection::bad("Introduction ID does not match keys"));
        }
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
        let digest = hash_value(&json!([hid, deposit.hash]));
        let proof = ProofWrite::rate_limited(
            body,
            deployment,
            RateLimitKind::Enter,
            epoch,
            &digest,
            period,
        )?;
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

pub const MAX_POST_REVISIONS: i64 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostVisibility {
    Visible,
    Hidden,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoardDeleteDecision {
    TransitionToHidden,
    AlreadyHidden,
}

#[derive(Clone, Copy, Debug)]
pub struct BoardPostId<'a>(&'a str);

impl<'a> BoardPostId<'a> {
    fn parse(raw: &'a Value) -> Result<Self, Rejection> {
        Ok(Self(hex_field(raw, 16, "Invalid post ID")?))
    }

    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardRevision(i64);

impl BoardRevision {
    pub fn new(value: i64) -> Result<Self, Rejection> {
        if !(0..=MAX_POST_REVISIONS).contains(&value) {
            return Err(Rejection::bad("Invalid post revision"));
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoardItemKind {
    Post,
    Comment,
}

impl BoardItemKind {
    pub const fn id_field(self) -> &'static str {
        match self {
            Self::Post => "post_id",
            Self::Comment => "comment_id",
        }
    }
    pub const fn edit_domain(self) -> &'static str {
        match self {
            Self::Post => "proxeny-board-edit-v1",
            Self::Comment => "proxeny-comment-edit-v1",
        }
    }
    pub const fn delete_domain(self) -> &'static str {
        match self {
            Self::Post => "proxeny-board-delete-v1",
            Self::Comment => "proxeny-comment-delete-v1",
        }
    }
    pub const fn allowed_padded_sizes(self) -> &'static [usize] {
        match self {
            Self::Post => &[4096, 8192],
            Self::Comment => &[2048],
        }
    }
}

#[derive(Clone, Copy)]
pub enum ModeratedObject {
    BoardPost,
    BoardComment,
    Poll,
}

impl ModeratedObject {
    pub fn parse(raw: &Value) -> Result<Self, Rejection> {
        match raw.as_str() {
            Some("board_post") => Ok(Self::BoardPost),
            Some("board_comment") => Ok(Self::BoardComment),
            Some("poll") => Ok(Self::Poll),
            _ => Err(Rejection::bad("Invalid object type")),
        }
    }
    pub const fn label(self) -> &'static str {
        match self {
            Self::BoardPost => "board_post",
            Self::BoardComment => "board_comment",
            Self::Poll => "poll",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditPubKeyHash(String);

impl EditPubKeyHash {
    pub fn parse(raw: &str) -> Result<Self, Rejection> {
        unhex::<32>(raw).ok_or(Rejection::bad("Invalid edit public key hash"))?;
        Ok(Self(raw.to_owned()))
    }

    pub fn parse_value(raw: &Value) -> Result<Self, Rejection> {
        Self::parse(protocol::text(raw, "Invalid edit public key hash")?)
    }

    pub fn from_key(key: &Ed25519PubKey) -> Self {
        let bytes = unhex::<32>(key.as_str()).expect("validated Ed25519 public key");
        Self(digest(&bytes))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for EditPubKeyHash {
    type Err = Rejection;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

pub struct BoardEditRequest<'a> {
    pub epoch: EpochNumber,
    kind: BoardItemKind,
    pub post_id: BoardPostId<'a>,
    revision: BoardRevision,
    pub envelope: Envelope,
    edit_pubkey: Ed25519PubKey,
    signature: &'a str,
}

impl<'a> BoardEditRequest<'a> {
    pub fn parse(body: &'a Value) -> Result<Self, Rejection> {
        Self::parse_kind(BoardItemKind::Post, body)
    }

    pub fn parse_kind(kind: BoardItemKind, body: &'a Value) -> Result<Self, Rejection> {
        protocol::fields(
            body,
            &[
                "epoch",
                kind.id_field(),
                "revision",
                "iv_hex",
                "ciphertext_hex",
                "edit_pubkey",
                "edit_sig",
            ],
            &[],
        )?;
        let epoch = write_epoch(body)?;
        let post_id = BoardPostId::parse(&body[kind.id_field()])?;
        let revision = protocol::integer(&body["revision"])
            .filter(|n| (1..=MAX_POST_REVISIONS).contains(n))
            .ok_or(Rejection::bad("Invalid post revision"))?;
        let edit_pubkey = protocol::text(&body["edit_pubkey"], "Invalid edit public key")?
            .parse::<Ed25519PubKey>()
            .map_err(|_| Rejection::bad("Invalid edit public key"))?;
        Ok(Self {
            kind,
            epoch,
            post_id,
            revision: BoardRevision::new(revision)?,
            envelope: protocol::validate_envelope(
                body,
                kind.allowed_padded_sizes(),
                EnvelopeKind::Symmetric,
            )?,
            edit_pubkey,
            signature: hex_field(&body["edit_sig"], 64, "Invalid edit signature")?,
        })
    }

    pub const fn revision(&self) -> BoardRevision {
        self.revision
    }

    pub fn signature_value(&self, deployment: &str) -> Value {
        let ciphertext_digest =
            digest(&hex::decode(&self.envelope.ciphertext_hex).expect("validated envelope"));
        json!([
            self.kind.edit_domain(),
            deployment,
            self.epoch.get().to_string(),
            self.post_id.as_str(),
            self.revision.get().to_string(),
            ciphertext_digest
        ])
    }
}

pub struct BoardDeleteRequest<'a> {
    pub epoch: EpochNumber,
    kind: BoardItemKind,
    pub post_id: BoardPostId<'a>,
    edit_pubkey: Ed25519PubKey,
    signature: &'a str,
}

impl<'a> BoardDeleteRequest<'a> {
    pub fn parse(body: &'a Value) -> Result<Self, Rejection> {
        Self::parse_kind(BoardItemKind::Post, body)
    }

    pub fn parse_kind(kind: BoardItemKind, body: &'a Value) -> Result<Self, Rejection> {
        protocol::fields(
            body,
            &["epoch", kind.id_field(), "edit_pubkey", "edit_sig"],
            &[],
        )?;
        let edit_pubkey = protocol::text(&body["edit_pubkey"], "Invalid edit public key")?
            .parse::<Ed25519PubKey>()
            .map_err(|_| Rejection::bad("Invalid edit public key"))?;
        Ok(Self {
            kind,
            epoch: write_epoch(body)?,
            post_id: BoardPostId::parse(&body[kind.id_field()])?,
            edit_pubkey,
            signature: hex_field(&body["edit_sig"], 64, "Invalid delete signature")?,
        })
    }

    pub fn signature_value(&self, deployment: &str) -> Value {
        json!([
            self.kind.delete_domain(),
            deployment,
            self.epoch.get().to_string(),
            self.post_id.as_str()
        ])
    }
}

pub struct BoardPersonaState {
    pub status: Option<protocol::persona::PersonaStatus>,
    pub presence: protocol::persona::EpochPresence,
}

pub struct BoardPostState {
    pub epoch: EpochNumber,
    pub visibility: PostVisibility,
    pub edit_pubkey_hash: Option<EditPubKeyHash>,
    pub revision: BoardRevision,
    pub persona: Option<BoardPersonaState>,
}

#[derive(Clone, Copy)]
pub struct BoardEditInput<'a> {
    pub deployment: &'a str,
    pub active_epoch: Option<i64>,
    pub post: Option<&'a BoardPostState>,
    pub request: &'a BoardEditRequest<'a>,
}

pub fn decide_board_edit(input: BoardEditInput<'_>) -> Result<(), Rejection> {
    let post = input.post.ok_or(Rejection::new(404, "Post not found"))?;
    protocol::active_epoch(post.epoch.get(), input.active_epoch)?;
    protocol::active_epoch(input.request.epoch.get(), Some(post.epoch.get()))?;
    if post.visibility == PostVisibility::Hidden {
        return Err(Rejection::new(409, "Post is hidden"));
    }
    let expected_hash = post
        .edit_pubkey_hash
        .as_ref()
        .ok_or(Rejection::new(403, "Post cannot be edited"))?;
    if let Some(persona) = &post.persona {
        protocol::persona::decide_persona_post(persona.status, persona.presence)?;
    }
    // P2PKH-style reveal: confirm the revealed pubkey hashes to the committed hash before verifying signature.
    if EditPubKeyHash::from_key(&input.request.edit_pubkey) != *expected_hash {
        return Err(Rejection::new(403, "Invalid edit signature"));
    }
    if !verify_value(
        input.request.edit_pubkey.as_str(),
        &input.request.signature_value(input.deployment),
        input.request.signature,
    ) {
        return Err(Rejection::new(403, "Invalid edit signature"));
    }
    if post.revision.get() >= MAX_POST_REVISIONS {
        return Err(Rejection::new(409, "Post edit limit reached"));
    }
    if input.request.revision.get() != post.revision.get() + 1 {
        return Err(Rejection::new(409, "Post revision conflict"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct BoardDeleteInput<'a> {
    pub deployment: &'a str,
    pub active_epoch: Option<i64>,
    pub post: Option<&'a BoardPostState>,
    pub request: &'a BoardDeleteRequest<'a>,
}

pub fn decide_board_delete(input: BoardDeleteInput<'_>) -> Result<BoardDeleteDecision, Rejection> {
    let post = input.post.ok_or(Rejection::new(404, "Post not found"))?;
    protocol::active_epoch(post.epoch.get(), input.active_epoch)?;
    protocol::active_epoch(input.request.epoch.get(), Some(post.epoch.get()))?;
    let expected_hash = post
        .edit_pubkey_hash
        .as_ref()
        .ok_or(Rejection::new(403, "Post cannot be deleted"))?;
    if EditPubKeyHash::from_key(&input.request.edit_pubkey) != *expected_hash {
        return Err(Rejection::new(403, "Invalid delete signature"));
    }
    if !verify_value(
        input.request.edit_pubkey.as_str(),
        &input.request.signature_value(input.deployment),
        input.request.signature,
    ) {
        return Err(Rejection::new(403, "Invalid delete signature"));
    }
    // Possession of the per-post key permits deletion even after persona mute/burn.
    Ok(match post.visibility {
        PostVisibility::Visible => BoardDeleteDecision::TransitionToHidden,
        PostVisibility::Hidden => BoardDeleteDecision::AlreadyHidden,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateMessageKind {
    Response,
    Mailbox,
}

impl PrivateMessageKind {
    pub const fn id_field(self) -> &'static str {
        match self {
            Self::Response => "response_id",
            Self::Mailbox => "msg_id",
        }
    }

    pub const fn delete_domain(self) -> &'static str {
        match self {
            Self::Response => "proxeny-response-delete-v1",
            Self::Mailbox => "proxeny-mailbox-delete-v1",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochLookup {
    Exists,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateMessageDeleteDecision {
    DeleteRow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateMessageRowState {
    pub epoch: EpochNumber,
    pub delete_pubkey_hash: Option<EditPubKeyHash>,
}

pub struct PrivateMessageDeleteRequest<'a> {
    pub kind: PrivateMessageKind,
    pub epoch: EpochNumber,
    pub id: &'a str,
    pub delete_pubkey: Ed25519PubKey,
    signature: &'a str,
}

impl<'a> PrivateMessageDeleteRequest<'a> {
    pub fn parse(kind: PrivateMessageKind, body: &'a Value) -> Result<Self, Rejection> {
        let id_field = kind.id_field();
        protocol::fields(
            body,
            &["epoch", id_field, "delete_pubkey", "delete_sig"],
            &[],
        )?;
        let epoch = protocol::epoch(&body["epoch"]).map_err(|_| Rejection::bad("Invalid epoch"))?;
        let id = hex_field(&body[id_field], 16, "Invalid message ID")?;
        let delete_pubkey = protocol::text(&body["delete_pubkey"], "Invalid delete public key")?
            .parse::<Ed25519PubKey>()
            .map_err(|_| Rejection::bad("Invalid delete public key"))?;
        let signature = hex_field(&body["delete_sig"], 64, "Invalid delete signature")?;
        Ok(Self {
            kind,
            epoch,
            id,
            delete_pubkey,
            signature,
        })
    }

    pub fn signature_value(&self, deployment: &str) -> Value {
        json!([
            self.kind.delete_domain(),
            deployment,
            self.epoch.get().to_string(),
            self.id
        ])
    }
}

#[derive(Clone, Copy)]
pub struct PrivateMessageDeleteInput<'a> {
    pub deployment: &'a str,
    pub epoch_lookup: EpochLookup,
    pub row: Option<&'a PrivateMessageRowState>,
    pub request: &'a PrivateMessageDeleteRequest<'a>,
}

pub fn decide_private_message_delete(
    input: PrivateMessageDeleteInput<'_>,
) -> Result<PrivateMessageDeleteDecision, Rejection> {
    // Verify proof of possession before probing row presence so unauthenticated callers
    // cannot enumerate response or message existence across epochs.
    if !verify_value(
        input.request.delete_pubkey.as_str(),
        &input.request.signature_value(input.deployment),
        input.request.signature,
    ) {
        return Err(Rejection::new(403, "Invalid delete signature"));
    }
    if matches!(input.epoch_lookup, EpochLookup::Missing) {
        return Err(Rejection::new(404, "Epoch not found"));
    }
    let Some(row) = input.row else {
        return Err(Rejection::new(404, "Message not found"));
    };
    if row.epoch != input.request.epoch {
        return Err(Rejection::new(404, "Message not found"));
    }
    let Some(expected_hash) = &row.delete_pubkey_hash else {
        return Err(Rejection::new(
            403,
            "Message cannot be deleted on coordinator",
        ));
    };
    if EditPubKeyHash::from_key(&input.request.delete_pubkey) != *expected_hash {
        return Err(Rejection::new(403, "Invalid delete public key"));
    }
    Ok(PrivateMessageDeleteDecision::DeleteRow)
}

#[cfg(test)]
mod board_tests {
    use super::*;
    use crate::{
        crypto::{public_key, sign_value},
        protocol::persona::{EpochPresence, PersonaStatus},
    };
    use ed25519_dalek::SigningKey;

    fn edit_body(key: &SigningKey, revision: i64) -> Value {
        let mut body = json!({"epoch": 1, "post_id": "ab".repeat(16), "revision": revision,
            "iv_hex": "cd".repeat(12), "ciphertext_hex": "ef".repeat(4112),
            "edit_pubkey": public_key(key), "edit_sig": "00".repeat(64)});
        let value = BoardEditRequest::parse(&body)
            .unwrap()
            .signature_value("test");
        body["edit_sig"] = json!(sign_value(key, &value));
        body
    }

    fn delete_body(key: &SigningKey) -> Value {
        let mut body = json!({"epoch": 1, "post_id": "ab".repeat(16),
            "edit_pubkey": public_key(key), "edit_sig": "00".repeat(64)});
        let value = BoardDeleteRequest::parse(&body)
            .unwrap()
            .signature_value("test");
        body["edit_sig"] = json!(sign_value(key, &value));
        body
    }

    fn post(key: &SigningKey) -> BoardPostState {
        let pk: Ed25519PubKey = public_key(key).parse().unwrap();
        BoardPostState {
            epoch: EpochNumber::new(1).unwrap(),
            visibility: PostVisibility::Visible,
            edit_pubkey_hash: Some(EditPubKeyHash::from_key(&pk)),
            revision: BoardRevision::new(0).unwrap(),
            persona: None,
        }
    }

    #[test]
    fn edits_enforce_ordered_guards_and_revision_cap() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let body = edit_body(&key, 1);
        let request = BoardEditRequest::parse(&body).unwrap();
        let check = |post: Option<&BoardPostState>, active_epoch| {
            decide_board_edit(BoardEditInput {
                deployment: "test",
                active_epoch,
                post,
                request: &request,
            })
        };
        assert_eq!(
            check(None, Some(1)),
            Err(Rejection::new(404, "Post not found"))
        );
        let mut state = post(&key);
        assert_eq!(check(Some(&state), Some(1)), Ok(()));
        for epoch in [None, Some(2)] {
            assert_eq!(
                check(Some(&state), epoch),
                Err(Rejection::new(409, "Epoch is not active"))
            );
        }
        state.visibility = PostVisibility::Hidden;
        assert_eq!(
            check(Some(&state), Some(1)),
            Err(Rejection::new(409, "Post is hidden"))
        );
        state.visibility = PostVisibility::Visible;
        state.edit_pubkey_hash = None;
        assert_eq!(
            check(Some(&state), Some(1)),
            Err(Rejection::new(403, "Post cannot be edited"))
        );
        let wrong_pk: Ed25519PubKey = public_key(&SigningKey::from_bytes(&[8; 32]))
            .parse()
            .unwrap();
        state.edit_pubkey_hash = Some(EditPubKeyHash::from_key(&wrong_pk));
        assert_eq!(
            check(Some(&state), Some(1)),
            Err(Rejection::new(403, "Invalid edit signature"))
        );
        state = post(&key);
        for (status, presence, message) in [
            (
                PersonaStatus::Muted,
                EpochPresence::ActiveInEpoch,
                "Persona is muted",
            ),
            (
                PersonaStatus::Burned,
                EpochPresence::ActiveInEpoch,
                "Persona is burned",
            ),
            (
                PersonaStatus::Active,
                EpochPresence::InactiveInEpoch,
                "Persona is not active in this epoch",
            ),
        ] {
            state.persona = Some(BoardPersonaState {
                status: Some(status),
                presence,
            });
            assert_eq!(
                check(Some(&state), Some(1)),
                Err(Rejection::new(403, message))
            );
        }
        state.persona = None;
        state.revision = BoardRevision::new(1).unwrap();
        assert_eq!(
            check(Some(&state), Some(1)),
            Err(Rejection::new(409, "Post revision conflict"))
        );
        for revision in 1..=MAX_POST_REVISIONS {
            let body = edit_body(&key, revision);
            let request = BoardEditRequest::parse(&body).unwrap();
            state.revision = BoardRevision::new(revision - 1).unwrap();
            assert_eq!(
                decide_board_edit(BoardEditInput {
                    deployment: "test",
                    active_epoch: Some(1),
                    post: Some(&state),
                    request: &request,
                }),
                Ok(())
            );
        }
        state.revision = BoardRevision::new(MAX_POST_REVISIONS).unwrap();
        assert_eq!(
            check(Some(&state), Some(1)),
            Err(Rejection::new(409, "Post edit limit reached"))
        );
        assert!(BoardRevision::new(MAX_POST_REVISIONS + 1).is_err());
        assert!(BoardRevision::new(-1).is_err());
    }

    #[test]
    fn deletes_authenticate_even_when_hidden_and_ignore_persona_status() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let body = delete_body(&key);
        let request = BoardDeleteRequest::parse(&body).unwrap();
        let check = |post: Option<&BoardPostState>, active_epoch| {
            decide_board_delete(BoardDeleteInput {
                deployment: "test",
                active_epoch,
                post,
                request: &request,
            })
        };
        assert_eq!(
            check(None, Some(1)),
            Err(Rejection::new(404, "Post not found"))
        );
        let mut state = post(&key);
        for status in [
            PersonaStatus::Active,
            PersonaStatus::Muted,
            PersonaStatus::Burned,
        ] {
            state.persona = Some(BoardPersonaState {
                status: Some(status),
                presence: EpochPresence::InactiveInEpoch,
            });
            assert_eq!(
                check(Some(&state), Some(1)),
                Ok(BoardDeleteDecision::TransitionToHidden)
            );
        }
        state.visibility = PostVisibility::Hidden;
        assert_eq!(
            check(Some(&state), Some(1)),
            Ok(BoardDeleteDecision::AlreadyHidden)
        );
        assert_eq!(
            check(Some(&state), Some(2)),
            Err(Rejection::new(409, "Epoch is not active"))
        );
        state.edit_pubkey_hash = None;
        assert_eq!(
            check(Some(&state), Some(1)),
            Err(Rejection::new(403, "Post cannot be deleted"))
        );
        let wrong_pk: Ed25519PubKey = public_key(&SigningKey::from_bytes(&[8; 32]))
            .parse()
            .unwrap();
        state.edit_pubkey_hash = Some(EditPubKeyHash::from_key(&wrong_pk));
        assert_eq!(
            check(Some(&state), Some(1)),
            Err(Rejection::new(403, "Invalid delete signature"))
        );
    }

    #[test]
    fn mutation_boundaries_and_signature_binding_are_strict() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let state = post(&key);
        for (field, value) in [
            ("revision", json!(0)),
            ("revision", json!(21)),
            ("revision", json!(1.5)),
            ("revision", json!("1")),
            ("epoch", json!(0)),
            ("post_id", json!("ab".repeat(15))),
            ("edit_sig", json!("ab".repeat(63))),
            ("iv_hex", json!("ab".repeat(11))),
            ("ciphertext_hex", json!("ab".repeat(4096))),
            ("extra", json!(1)),
        ] {
            let mut body = edit_body(&key, 1);
            body[field] = value;
            assert!(BoardEditRequest::parse(&body).is_err(), "{field}");
        }
        for (field, value) in [
            ("revision", json!(2)),
            ("post_id", json!("ac".repeat(16))),
            ("ciphertext_hex", json!("ab".repeat(4112))),
            ("edit_sig", json!("00".repeat(64))),
        ] {
            let mut body = edit_body(&key, 1);
            body[field] = value;
            let request = BoardEditRequest::parse(&body).unwrap();
            assert_eq!(
                decide_board_edit(BoardEditInput {
                    deployment: "test",
                    active_epoch: Some(1),
                    post: Some(&state),
                    request: &request,
                }),
                Err(Rejection::new(403, "Invalid edit signature"))
            );
        }
        for (field, value) in [
            ("epoch", json!(0)),
            ("post_id", json!("ab")),
            ("edit_sig", json!("zz".repeat(64))),
            ("extra", json!(1)),
        ] {
            let mut body = delete_body(&key);
            body[field] = value;
            assert!(BoardDeleteRequest::parse(&body).is_err());
        }
    }

    #[test]
    fn v2_creation_binds_edit_key_and_preserves_v1() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let pk = public_key(&key);
        let pk_hash = digest(key.verifying_key().as_bytes());
        let mut body = json!({"epoch": 1, "period": "2026-01-01", "slot": 0, "proof": {},
            "post_id": "ab".repeat(16), "iv_hex": "cd".repeat(12), "ciphertext_hex": "ef".repeat(4112)});
        let parse = |body: &Value| {
            EncryptedWrite::parse(ObjectKind::Board, body, "test", "2026-01-01")
                .map(|write| (write.edit_pubkey_hash, write.proof.message))
        };
        let legacy = parse(&body).unwrap();
        assert_eq!(legacy.0, None);
        for invalid in [Value::Null, json!("zz".repeat(32)), json!("ab"), json!(1)] {
            body["edit_pubkey_hash"] = invalid;
            assert_eq!(
                parse(&body),
                Err(Rejection::bad("Invalid edit public key hash"))
            );
        }
        body["edit_pubkey_hash"] = json!(pk_hash);
        let anon = parse(&body).unwrap();
        assert_eq!(anon.0, Some(pk_hash.clone()));
        assert_ne!(anon.1, legacy.1);
        let ciphertext_digest = digest(&vec![0xef; 4112]);
        body["persona_pk"] = json!(pk);
        body["persona_sig"] = json!(sign_value(
            &key,
            &json!([
                "proxeny-board-persona-v3",
                "test",
                "1",
                body["post_id"],
                pk_hash,
                ciphertext_digest
            ])
        ));
        assert!(parse(&body).is_ok());
        body["edit_pubkey_hash"] = json!(digest(
            SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes()
        ));
        assert_eq!(
            parse(&body),
            Err(Rejection::new(403, "Invalid persona signature"))
        );
        body.as_object_mut().unwrap().remove("edit_pubkey_hash");
        assert_eq!(
            parse(&body),
            Err(Rejection::new(403, "Invalid persona signature"))
        );
        body["persona_sig"] = json!(sign_value(
            &key,
            &json!([
                "proxeny-board-persona-v1",
                "test",
                "1",
                body["post_id"],
                ciphertext_digest
            ])
        ));
        assert!(parse(&body).is_ok());
    }
}

#[cfg(test)]
mod comment_tests {
    use super::*;
    use crate::{
        crypto::{public_key, sign_value},
        protocol::persona::{EpochPresence, PersonaStatus},
    };
    use ed25519_dalek::SigningKey;

    #[test]
    fn comment_creation_binds_thread_envelope_and_key_and_uses_daily_slots() {
        let key = SigningKey::from_bytes(&[9; 32]);
        for edit_key_hash in [None, Some(digest(key.verifying_key().as_bytes()))] {
            let mut body = json!({"epoch": 1, "comment_id": "ab".repeat(16), "thread_tag": "cd".repeat(32),
                "iv_hex": "ef".repeat(12), "ciphertext_hex": "12".repeat(2064),
                "period": "2026-01-01", "slot": 29, "proof": {}});
            if let Some(hash) = &edit_key_hash {
                body["edit_pubkey_hash"] = json!(hash);
            }
            let expected = match &edit_key_hash {
                Some(hash) => json!([
                    "intro-comment-v3",
                    body["comment_id"],
                    body["thread_tag"],
                    body["iv_hex"],
                    body["ciphertext_hex"],
                    hash
                ]),
                None => json!([
                    "intro-comment-v1",
                    body["comment_id"],
                    body["thread_tag"],
                    body["iv_hex"],
                    body["ciphertext_hex"]
                ]),
            };
            let parsed =
                EncryptedWrite::parse(ObjectKind::Comment, &body, "test", "2026-01-01").unwrap();
            assert_eq!(
                parsed.proof.message,
                protocol::signal(&json!([
                    "intro-msg-v2",
                    "test",
                    "1",
                    "comment",
                    hash_value(&expected)
                ]))
            );
            let scope = parsed.proof.scope.clone();
            assert_eq!(
                scope,
                protocol::signal(&json!([
                    "intro-scope-v2",
                    "test",
                    "1",
                    "comment",
                    "2026-01-01",
                    "29"
                ]))
            );
            body["persona_pk"] = json!(public_key(&key));
            let mut signature = json!([
                if edit_key_hash.is_some() {
                    "proxeny-persona-comment-v3"
                } else {
                    "proxeny-persona-comment-v1"
                },
                "test",
                "1",
                body["comment_id"],
                body["thread_tag"],
                digest(&[0x12; 2064])
            ]);
            if let Some(hash) = &edit_key_hash {
                signature.as_array_mut().unwrap().push(json!(hash));
            }
            body["persona_sig"] = json!(sign_value(&key, &signature));
            assert!(
                EncryptedWrite::parse(ObjectKind::Comment, &body, "test", "2026-01-01")
                    .unwrap()
                    .persona_pk_hash
                    .is_some()
            );
            for (field, value) in [
                ("slot", json!(30)),
                ("slot", json!(-1)),
                ("thread_tag", json!("ee".repeat(32))),
                ("thread_tag", json!("bad")),
                ("iv_hex", json!("bad")),
                ("ciphertext_hex", json!("12".repeat(4112))),
                ("period", json!("2026-01-02")),
                ("persona_sig", json!("00".repeat(64))),
            ] {
                let mut invalid = body.clone();
                invalid[field] = value;
                assert!(
                    EncryptedWrite::parse(ObjectKind::Comment, &invalid, "test", "2026-01-01")
                        .is_err(),
                    "{field}"
                );
            }
        }
    }

    #[test]
    fn comment_edits_and_deletes_obey_shared_state_machine_and_distinct_domains() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let id = "ab".repeat(16);
        let edit_value = json!([
            "proxeny-comment-edit-v1",
            "test",
            "1",
            id,
            "1",
            digest(&[0xef; 2064])
        ]);
        let body = json!({"epoch": 1, "comment_id": id, "revision": 1, "iv_hex": "cd".repeat(12),
            "ciphertext_hex": "ef".repeat(2064), "edit_pubkey": public_key(&key), "edit_sig": sign_value(&key, &edit_value)});
        let request = BoardEditRequest::parse_kind(BoardItemKind::Comment, &body).unwrap();
        assert_eq!(request.signature_value("test"), edit_value);
        assert!(BoardEditRequest::parse(&body).is_err());
        let delete_value = json!(["proxeny-comment-delete-v1", "test", "1", id]);
        let deletion = json!({"epoch": 1, "comment_id": id, "edit_pubkey": public_key(&key), "edit_sig": sign_value(&key, &delete_value)});
        let deletion = BoardDeleteRequest::parse_kind(BoardItemKind::Comment, &deletion).unwrap();
        assert_eq!(deletion.signature_value("test"), delete_value);
        let pk: Ed25519PubKey = public_key(&key).parse().unwrap();
        for visibility in [PostVisibility::Visible, PostVisibility::Hidden] {
            for epoch in [1, 2] {
                for status in [
                    None,
                    Some(PersonaStatus::Active),
                    Some(PersonaStatus::Muted),
                    Some(PersonaStatus::Burned),
                ] {
                    for revision in [0, 1, MAX_POST_REVISIONS] {
                        let post = BoardPostState {
                            epoch: EpochNumber::new(1).unwrap(),
                            visibility,
                            edit_pubkey_hash: Some(EditPubKeyHash::from_key(&pk)),
                            revision: BoardRevision::new(revision).unwrap(),
                            persona: status.map(|status| BoardPersonaState {
                                status: Some(status),
                                presence: EpochPresence::ActiveInEpoch,
                            }),
                        };
                        let editable = visibility == PostVisibility::Visible
                            && epoch == 1
                            && revision == 0
                            && matches!(status, None | Some(PersonaStatus::Active));
                        assert_eq!(
                            decide_board_edit(BoardEditInput {
                                deployment: "test",
                                active_epoch: Some(epoch),
                                post: Some(&post),
                                request: &request
                            })
                            .is_ok(),
                            editable
                        );
                        assert_eq!(
                            decide_board_delete(BoardDeleteInput {
                                deployment: "test",
                                active_epoch: Some(epoch),
                                post: Some(&post),
                                request: &deletion
                            })
                            .is_ok(),
                            epoch == 1
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod intro_deposit_tests {
    use ed25519_dalek::SigningKey;
    use serde_json::{Value, json};

    use super::*;
    use crate::crypto::{public_key, sign_value};

    fn signed_deposit_body(
        deployment: &str,
        role: Role,
        req_key: &SigningKey,
        resp_key: &SigningKey,
        intro_salt: &str,
        hid_override: Option<String>,
        include_proof: bool,
    ) -> Value {
        let req_pub = public_key(req_key);
        let resp_pub = public_key(resp_key);
        let epoch = EpochNumber::new(1).unwrap();
        let hid = hid_override
            .unwrap_or_else(|| intro_hid_v2(deployment, epoch, intro_salt, &req_pub, &resp_pub));
        let ephem_pub = "11".repeat(32);
        let iv_hex = "22".repeat(12);
        let ciphertext_hex = "33".repeat(CONTACT_SIZE + 16);
        let envelope = Envelope {
            ephem_pub: Some(ephem_pub.clone()),
            iv_hex: iv_hex.clone(),
            ciphertext_hex: ciphertext_hex.clone(),
        };
        let pkg_hash = protocol::package_hash(&envelope);
        let (own_key, own_pub) = match role {
            Role::Requester => (req_key, req_pub.as_str()),
            Role::Responder => (resp_key, resp_pub.as_str()),
        };
        let sig_payload = json!([
            "intro-deposit-v1",
            deployment,
            "1",
            hid,
            role.label(),
            own_pub,
            pkg_hash
        ]);
        let signature = sign_value(own_key, &sig_payload);
        let mut body = json!({
            "epoch": 1,
            "hid": hid,
            "intro_salt": intro_salt,
            "role": role.label(),
            "signature": signature,
            "req_sig_pub": req_pub,
            "resp_sig_pub": resp_pub,
            "pkg_hash": pkg_hash,
            "ephem_pub": ephem_pub,
            "iv_hex": iv_hex,
            "ciphertext_hex": ciphertext_hex,
        });
        if include_proof {
            let map = body.as_object_mut().unwrap();
            map.insert("period".into(), json!("2026-01-01"));
            map.insert("slot".into(), json!(0));
            map.insert(
                "proof".into(),
                json!({
                    "merkleTreeDepth": 16,
                    "merkleTreeRoot": "1",
                    "nullifier": "2",
                    "message": "3",
                    "scope": "4",
                    "points": ["1", "2", "3", "4", "5", "6", "7", "8"]
                }),
            );
        }
        body
    }

    #[test]
    fn requester_and_responder_deposits_both_require_proof_and_key_bound_hid() {
        let req = SigningKey::from_bytes(&[1; 32]);
        let resp = SigningKey::from_bytes(&[2; 32]);
        let eve = SigningKey::from_bytes(&[3; 32]);
        let salt = "aa".repeat(32);

        // M1 impact 1: Unauthenticated requester deposit (no proof) must be rejected.
        let unauth_req =
            signed_deposit_body("test", Role::Requester, &req, &resp, &salt, None, false);
        assert!(IntroDeposit::parse(&unauth_req, "test", Some(1), "2026-01-01").is_err());

        // M1 impact 2: Targeted poisoning (attacker keys targeting honest pair's hid) must be rejected.
        let honest_hid = intro_hid_v2(
            "test",
            EpochNumber::new(1).unwrap(),
            &salt,
            &public_key(&req),
            &public_key(&resp),
        );
        let poisoned = signed_deposit_body(
            "test",
            Role::Requester,
            &eve,
            &resp,
            &salt,
            Some(honest_hid),
            true,
        );
        let err = IntroDeposit::parse(&poisoned, "test", Some(1), "2026-01-01")
            .err()
            .expect("poisoned hid must be rejected");
        assert_eq!(err.message, "Introduction ID does not match keys");

        // Both requester and responder parse cleanly when proof and key-bound hid are present.
        for role in [Role::Requester, Role::Responder] {
            let valid = signed_deposit_body("test", role, &req, &resp, &salt, None, true);
            let (deposit, _proof) = IntroDeposit::parse(&valid, "test", Some(1), "2026-01-01")
                .expect("valid deposit with proof");
            assert!(deposit.role == role);
        }
    }
}

#[cfg(test)]
mod private_message_delete_tests {
    use ed25519_dalek::SigningKey;
    use serde_json::{Value, json};

    use super::*;
    use crate::crypto::{public_key, sign_value};

    fn fake_proof() -> Value {
        json!({
            "merkleTreeDepth": 16,
            "merkleTreeRoot": "1",
            "nullifier": "2",
            "message": "3",
            "scope": "4",
            "points": ["1", "2", "3", "4", "5", "6", "7", "8"]
        })
    }

    fn signed_delete_body(
        kind: PrivateMessageKind,
        epoch: i64,
        id: &str,
        key: &SigningKey,
    ) -> Value {
        let mut body = json!({
            "epoch": epoch,
            kind.id_field(): id,
            "delete_pubkey": public_key(key),
            "delete_sig": "00".repeat(64),
        });
        let value = PrivateMessageDeleteRequest::parse(kind, &body)
            .unwrap()
            .signature_value("test");
        body["delete_sig"] = json!(sign_value(key, &value));
        body
    }

    #[test]
    fn delete_pubkey_hash_binds_response_and_mailbox_digests() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let pk: Ed25519PubKey = public_key(&key).parse().unwrap();
        let hash = EditPubKeyHash::from_key(&pk).as_str().to_owned();

        let resp_id = "ab".repeat(16);
        let resp_legacy = json!({
            "epoch": 1, "period": "2026-01-01", "slot": 0, "proof": fake_proof(),
            "response_id": resp_id, "ephem_pub": "11".repeat(32),
            "iv_hex": "22".repeat(12), "ciphertext_hex": "33".repeat(1024 + 16),
        });
        let parsed_legacy =
            EncryptedWrite::parse(ObjectKind::Response, &resp_legacy, "test", "2026-01-01")
                .unwrap();
        assert!(parsed_legacy.delete_pubkey_hash.is_none());

        let mut resp_v2 = resp_legacy.clone();
        resp_v2["delete_pubkey_hash"] = json!(hash);
        let parsed_v2 =
            EncryptedWrite::parse(ObjectKind::Response, &resp_v2, "test", "2026-01-01").unwrap();
        assert_eq!(parsed_v2.delete_pubkey_hash.as_deref(), Some(hash.as_str()));
        assert_ne!(parsed_legacy.proof.message, parsed_v2.proof.message);

        let msg_id = "cd".repeat(16);
        let mail_legacy = json!({
            "epoch": 1, "period": "2026-01-01", "slot": 0, "proof": fake_proof(),
            "msg_id": msg_id, "tag_hex": "ee".repeat(32), "ephem_pub": "11".repeat(32),
            "iv_hex": "22".repeat(12), "ciphertext_hex": "33".repeat(2048 + 16),
        });
        let mail_parsed_legacy =
            EncryptedWrite::parse(ObjectKind::Mailbox, &mail_legacy, "test", "2026-01-01").unwrap();
        assert!(mail_parsed_legacy.delete_pubkey_hash.is_none());

        let mut mail_v2 = mail_legacy.clone();
        mail_v2["delete_pubkey_hash"] = json!(hash);
        let mail_parsed_v2 =
            EncryptedWrite::parse(ObjectKind::Mailbox, &mail_v2, "test", "2026-01-01").unwrap();
        assert_eq!(
            mail_parsed_v2.delete_pubkey_hash.as_deref(),
            Some(hash.as_str())
        );
        assert_ne!(
            mail_parsed_legacy.proof.message,
            mail_parsed_v2.proof.message
        );
    }

    #[test]
    fn decide_private_message_delete_enforces_ordered_guards() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let wrong_key = SigningKey::from_bytes(&[6; 32]);
        let pk: Ed25519PubKey = public_key(&key).parse().unwrap();
        let expected_hash = EditPubKeyHash::from_key(&pk);
        let id = "12".repeat(16);

        for kind in [PrivateMessageKind::Response, PrivateMessageKind::Mailbox] {
            let valid_body = signed_delete_body(kind, 1, &id, &key);
            let request = PrivateMessageDeleteRequest::parse(kind, &valid_body).unwrap();

            let mut bad_sig = valid_body.clone();
            bad_sig["delete_sig"] = json!("00".repeat(64));
            let bad_sig_req = PrivateMessageDeleteRequest::parse(kind, &bad_sig).unwrap();
            assert_eq!(
                decide_private_message_delete(PrivateMessageDeleteInput {
                    deployment: "test",
                    epoch_lookup: EpochLookup::Exists,
                    row: None,
                    request: &bad_sig_req,
                }),
                Err(Rejection::new(403, "Invalid delete signature"))
            );

            assert_eq!(
                decide_private_message_delete(PrivateMessageDeleteInput {
                    deployment: "test",
                    epoch_lookup: EpochLookup::Missing,
                    row: None,
                    request: &request,
                }),
                Err(Rejection::new(404, "Epoch not found"))
            );

            assert_eq!(
                decide_private_message_delete(PrivateMessageDeleteInput {
                    deployment: "test",
                    epoch_lookup: EpochLookup::Exists,
                    row: None,
                    request: &request,
                }),
                Err(Rejection::new(404, "Message not found"))
            );

            let mismatched_epoch = PrivateMessageRowState {
                epoch: EpochNumber::new(2).unwrap(),
                delete_pubkey_hash: Some(expected_hash.clone()),
            };
            assert_eq!(
                decide_private_message_delete(PrivateMessageDeleteInput {
                    deployment: "test",
                    epoch_lookup: EpochLookup::Exists,
                    row: Some(&mismatched_epoch),
                    request: &request,
                }),
                Err(Rejection::new(404, "Message not found"))
            );

            let legacy_row = PrivateMessageRowState {
                epoch: EpochNumber::new(1).unwrap(),
                delete_pubkey_hash: None,
            };
            assert_eq!(
                decide_private_message_delete(PrivateMessageDeleteInput {
                    deployment: "test",
                    epoch_lookup: EpochLookup::Exists,
                    row: Some(&legacy_row),
                    request: &request,
                }),
                Err(Rejection::new(
                    403,
                    "Message cannot be deleted on coordinator"
                ))
            );

            let wrong_req_body = signed_delete_body(kind, 1, &id, &wrong_key);
            let wrong_req = PrivateMessageDeleteRequest::parse(kind, &wrong_req_body).unwrap();
            let valid_row = PrivateMessageRowState {
                epoch: EpochNumber::new(1).unwrap(),
                delete_pubkey_hash: Some(expected_hash.clone()),
            };
            assert_eq!(
                decide_private_message_delete(PrivateMessageDeleteInput {
                    deployment: "test",
                    epoch_lookup: EpochLookup::Exists,
                    row: Some(&valid_row),
                    request: &wrong_req,
                }),
                Err(Rejection::new(403, "Invalid delete public key"))
            );

            assert_eq!(
                decide_private_message_delete(PrivateMessageDeleteInput {
                    deployment: "test",
                    epoch_lookup: EpochLookup::Exists,
                    row: Some(&valid_row),
                    request: &request,
                }),
                Ok(PrivateMessageDeleteDecision::DeleteRow)
            );
        }
    }

    #[test]
    fn hybrid_pq_envelopes_accept_legacy_and_v2_sizes_and_reject_malformed() {
        let valid_x25519 = "11".repeat(32);
        let valid_xwing = format!("{}{}", "aa".repeat(1088), "22".repeat(32));
        let zero_xwing_suffix = format!("{}{}", "aa".repeat(1088), "00".repeat(32));

        // Legacy and v2 ciphertext sizes for board posts, responses, mailbox messages, and personas.
        for padded_size in [4096_usize, 8192] {
            let body = json!({
                "iv_hex": "ab".repeat(12),
                "ciphertext_hex": "cd".repeat(padded_size + 16),
            });
            assert!(
                protocol::validate_envelope(
                    &body,
                    ObjectKind::Board.allowed_padded_sizes(),
                    EnvelopeKind::Symmetric,
                )
                .is_ok()
            );
        }
        let intermediate = json!({
            "iv_hex": "ab".repeat(12),
            "ciphertext_hex": "cd".repeat(6144 + 16),
        });
        assert!(
            protocol::validate_envelope(
                &intermediate,
                ObjectKind::Board.allowed_padded_sizes(),
                EnvelopeKind::Symmetric,
            )
            .is_err()
        );

        for (ephem_pub, size) in [(&valid_x25519, 1024), (&valid_xwing, 4096)] {
            let resp = json!({
                "ephem_pub": ephem_pub,
                "iv_hex": "ab".repeat(12),
                "ciphertext_hex": "cd".repeat(size + 16),
            });
            assert!(
                protocol::validate_envelope(
                    &resp,
                    ObjectKind::Response.allowed_padded_sizes(),
                    EnvelopeKind::Ephemeral,
                )
                .is_ok()
            );
        }

        for bad_ephem in [
            "00".repeat(32),
            "11".repeat(64),
            zero_xwing_suffix,
            "11".repeat(1121),
        ] {
            let mail = json!({
                "ephem_pub": bad_ephem,
                "iv_hex": "ab".repeat(12),
                "ciphertext_hex": "cd".repeat(4096 + 16),
            });
            assert!(
                protocol::validate_envelope(
                    &mail,
                    ObjectKind::Mailbox.allowed_padded_sizes(),
                    EnvelopeKind::Ephemeral,
                )
                .is_err()
            );
        }

        for size in [256_usize, 2048] {
            let persona = json!({
                "iv_hex": "ab".repeat(12),
                "ciphertext_hex": "cd".repeat(size + 16),
            });
            assert!(
                protocol::validate_envelope(
                    &persona,
                    protocol::persona::PERSONA_SIZES,
                    EnvelopeKind::Symmetric,
                )
                .is_ok()
            );
        }
    }
}
