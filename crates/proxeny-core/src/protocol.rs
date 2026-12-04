pub mod community;
pub mod persona;

pub use crate::tree::HistoryEntryKind;
pub use community::{EncryptedWrite, IntroDeposit, ObjectKind, PollVote};

use ark_bn254::{Fq, Fr};
use ark_ff::{BigInt, PrimeField};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::{
    Rejection,
    crypto::{
        EpochKey, MAX_SAFE_INTEGER, RSA_BYTES, canonical, canonical_decimal, digest, hash_value,
        is_hex, parse_epoch_key, unhex, valid_epoch, valid_public_key, verify_value,
    },
    groth16,
    tree::{Commitment, Epoch, History, MAX_ENTRIES, MAX_LEAVES, epoch_manifest},
};

pub fn fields<'a>(
    value: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map<String, Value>, Rejection> {
    let invalid = Rejection::bad("Invalid request fields");
    let Some(object) = value.as_object() else {
        return Err(invalid);
    };
    if !required.iter().all(|key| object.contains_key(*key)) {
        return Err(invalid);
    }
    if !object
        .keys()
        .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
    {
        return Err(invalid);
    }
    Ok(object)
}

pub fn integer(value: &Value) -> Option<i64> {
    let n = value.as_f64()?;
    if n.fract() != 0.0 || n.abs() > MAX_SAFE_INTEGER as f64 {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "checked integral and within MAX_SAFE_INTEGER"
    )]
    Some(n as i64)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochNumber(i64);

impl EpochNumber {
    pub fn new(number: i64) -> Result<Self, Rejection> {
        if !valid_epoch(number) {
            return Err(Rejection::bad("Invalid epoch"));
        }
        Ok(Self(number))
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

pub fn epoch(value: &Value) -> Result<EpochNumber, Rejection> {
    integer(value)
        .ok_or_else(|| Rejection::bad("Invalid epoch"))
        .and_then(EpochNumber::new)
}

pub fn text<'a>(value: &'a Value, error: &'static str) -> Result<&'a str, Rejection> {
    value.as_str().ok_or_else(|| Rejection::bad(error))
}

/// A canonical SHA-256 digest of the raw epoch read token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadTokenHash([u8; 32]);

impl ReadTokenHash {
    pub fn parse(raw: &str) -> Result<Self, Rejection> {
        unhex(raw)
            .map(Self)
            .ok_or(Rejection::bad("Epoch requires read token hash"))
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadTokenHeader<'a> {
    Missing,
    Duplicate,
    Present(&'a str),
}

pub fn verify_read_token(
    header: ReadTokenHeader<'_>,
    pinned_hash: Option<&str>,
) -> Result<(), Rejection> {
    let required = Rejection::new(401, "Read token required");
    let invalid = Rejection::new(401, "Invalid read token");
    let raw = match header {
        ReadTokenHeader::Missing => return Err(required),
        ReadTokenHeader::Duplicate => {
            return Err(Rejection::new(401, "Duplicate read token header"));
        }
        ReadTokenHeader::Present(raw) => raw,
    };
    let token = unhex::<32>(raw).ok_or(Rejection::new(401, "Invalid read token"))?;
    let Some(pinned_hash) = pinned_hash else {
        return Err(required);
    };
    let pinned = ReadTokenHash::parse(pinned_hash).map_err(|_| invalid)?;
    let actual = Sha256::digest(token);
    // Compare every byte, without a mismatch-dependent early return.
    let difference = actual
        .iter()
        .zip(pinned.0)
        .fold(0_u8, |diff, (a, b)| diff | (a ^ b));
    if difference != 0 {
        return Err(Rejection::new(401, "Invalid read token"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteAccess {
    Writable,
    Paused,
}

impl WriteAccess {
    pub const fn check(self) -> Result<(), Rejection> {
        match self {
            Self::Writable => Ok(()),
            Self::Paused => Err(Rejection::new(402, "Writes are paused")),
        }
    }
}

const fn within_window(config: &Epoch, now: i64) -> bool {
    config.opens <= now && now < config.closes
}

#[derive(Debug, PartialEq, Eq)]
pub enum Redemption {
    Retry,
    AlreadyEnrolled,
    Used,
    Invalid,
    Accept,
}

impl Redemption {
    pub const fn status(&self) -> &'static str {
        match self {
            Self::Accept | Self::Retry => "accepted",
            Self::AlreadyEnrolled => "already-enrolled",
            Self::Used => "used",
            Self::Invalid => "invalid",
        }
    }
}

pub struct RedemptionRequest<'a> {
    pub epoch: EpochNumber,
    pub message: [u8; 32],
    pub signature: [u8; RSA_BYTES],
    pub commitment: Commitment<'a>,
}

impl<'a> RedemptionRequest<'a> {
    pub fn parse(body: &'a Value) -> Result<Self, Rejection> {
        fields(
            body,
            &["epoch", "token_msg", "token_sig", "commitment"],
            &[],
        )?;
        let invalid = || Rejection::bad("Invalid redemption encoding");
        let epoch = epoch(&body["epoch"]).map_err(|_| invalid())?;
        let message = body["token_msg"]
            .as_str()
            .and_then(unhex)
            .ok_or_else(invalid)?;
        let signature = body["token_sig"]
            .as_str()
            .and_then(unhex)
            .ok_or_else(invalid)?;
        let commitment = Commitment::parse(text(&body["commitment"], "Invalid commitment")?)?;
        Ok(Self {
            epoch,
            message,
            signature,
            commitment,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enrollment<'a> {
    Pending { token_hash: &'a str },
    Sealed,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenSpend {
    Unspent,
    Spent,
}

#[derive(Clone, Copy)]
pub struct RedemptionInput<'a> {
    pub access: WriteAccess,
    pub active_epoch: Option<i64>,
    pub config: &'a Epoch,
    pub now: i64,
    pub enrollment: Enrollment<'a>,
    pub token_hash: &'a str,
    pub token_spend: TokenSpend,
    pub spent_count: usize,
    pub capacity: usize,
}

pub fn decide_redemption(
    input: RedemptionInput<'_>,
    signature_valid: impl FnOnce() -> bool,
) -> Result<Redemption, Rejection> {
    input.access.check()?;
    match input.enrollment {
        Enrollment::Pending { token_hash } if token_hash == input.token_hash => {
            return Ok(Redemption::Retry);
        }
        Enrollment::Pending { .. } | Enrollment::Sealed => return Ok(Redemption::AlreadyEnrolled),
        Enrollment::Missing => {}
    }
    if input.token_spend == TokenSpend::Spent {
        return Ok(Redemption::Used);
    }
    if input.active_epoch != Some(input.config.epoch) {
        return Ok(Redemption::Invalid);
    }
    if !within_window(input.config, input.now) {
        return Ok(Redemption::Invalid);
    }
    if input.spent_count >= input.capacity {
        return Ok(Redemption::Invalid);
    }
    if !signature_valid() {
        return Ok(Redemption::Invalid);
    }
    Ok(Redemption::Accept)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochActivation {
    RegisterOnly,
    Activate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochKeyAvailability {
    Available,
    Pinned,
}

enum SuppliedBound {
    Invalid,
    Valid(EpochNumber),
}

enum SuppliedReadTokenHash {
    Invalid,
    Valid(ReadTokenHash),
}

pub struct EpochRegistrationRequest {
    pub epoch: EpochNumber,
    pub key: Option<EpochKey>,
    opens: Option<SuppliedBound>,
    closes: Option<SuppliedBound>,
    activation: EpochActivation,
    read_token_hash: Option<SuppliedReadTokenHash>,
}

impl EpochRegistrationRequest {
    pub fn parse(body: &Value) -> Result<Self, Rejection> {
        fields(
            body,
            &["epoch"],
            &["spki", "opens", "closes", "activate", "read_token_hash"],
        )?;
        let epoch = epoch(&body["epoch"])?;
        let activation = match body.get("activate") {
            None | Some(Value::Bool(true)) => EpochActivation::Activate,
            Some(Value::Bool(false)) => EpochActivation::RegisterOnly,
            Some(_) => return Err(Rejection::bad("Invalid epoch registration")),
        };
        let key = body
            .get("spki")
            .map(|value| parse_epoch_key(text(value, "Expected a canonical 3072-bit RSA SPKI")?))
            .transpose()?;
        let bound = |name| {
            body.get(name).map(|value| match self::epoch(value) {
                Ok(value) => SuppliedBound::Valid(value),
                Err(_) => SuppliedBound::Invalid,
            })
        };
        Ok(Self {
            epoch,
            key,
            read_token_hash: body.get("read_token_hash").map(|value| {
                match value
                    .as_str()
                    .and_then(|raw| ReadTokenHash::parse(raw).ok())
                {
                    Some(hash) => SuppliedReadTokenHash::Valid(hash),
                    None => SuppliedReadTokenHash::Invalid,
                }
            }),
            opens: bound("opens"),
            closes: bound("closes"),
            activation,
        })
    }
}

pub struct EpochRegistration<'a> {
    pub deployment: &'a str,
    pub public_key: &'a str,
    pub active_epoch: Option<i64>,
    pub existing: Option<Epoch>,
    pub existing_read_token_hash: Option<String>,
    pub request: &'a EpochRegistrationRequest,
    pub now: i64,
    pub key_availability: EpochKeyAvailability,
    pub capacity: usize,
}

pub struct EpochPlan {
    pub config: Epoch,
    pub initial_mint: Option<HistoryUpdate>,
    pub activation: EpochActivation,
    pub seal_outgoing: Option<i64>,
    pub pin_read_token_hash: Option<String>,
}

pub fn plan_epoch_registration(input: EpochRegistration<'_>) -> Result<EpochPlan, Rejection> {
    let d = input.deployment;
    let request = input.request;
    let epoch = request.epoch.get();
    let active = input.active_epoch.unwrap_or(0);
    let pin_read_token_hash = match (
        input.existing.as_ref(),
        input.existing_read_token_hash.as_deref(),
        &request.read_token_hash,
    ) {
        (Some(_), Some(pinned), Some(supplied)) => {
            match supplied {
                SuppliedReadTokenHash::Valid(hash) if hash.to_hex() == pinned => {}
                _ => {
                    return Err(Rejection::new(
                        409,
                        "Epoch read token hash is already pinned",
                    ));
                }
            }
            None
        }
        (Some(_), _, None) => None,
        (_, _, Some(SuppliedReadTokenHash::Valid(hash))) => Some(hash.to_hex()),
        _ => return Err(Rejection::bad("Epoch requires read token hash")),
    };
    let mut initial_mint = None;
    let config = if let Some(existing) = input.existing {
        if request
            .key
            .as_ref()
            .is_some_and(|key| key.spki() != existing.spki)
        {
            return Err(Rejection::new(409, "Epoch RSA key is already pinned"));
        }
        for (supplied, pinned) in [
            (&request.opens, existing.opens),
            (&request.closes, existing.closes),
        ] {
            match supplied {
                None => {}
                Some(SuppliedBound::Valid(bound)) if bound.get() == pinned => {}
                Some(_) => {
                    return Err(Rejection::new(
                        409,
                        "Epoch validity window is already pinned",
                    ));
                }
            }
        }
        existing
    } else {
        let invalid = Rejection::bad("Epoch requires RSA SPKI and validity window");
        let (Some(key), Some(SuppliedBound::Valid(opens)), Some(SuppliedBound::Valid(closes))) =
            (&request.key, &request.opens, &request.closes)
        else {
            return Err(invalid);
        };
        let (opens, closes) = (opens.get(), closes.get());
        if opens >= closes {
            return Err(invalid);
        }
        let max_entries = i64::try_from(MAX_ENTRIES).expect("MAX_ENTRIES fits i64");
        if epoch != active + 1 || epoch > max_entries {
            return Err(Rejection::new(409, "Epochs must open in order"));
        }
        if input.key_availability == EpochKeyAvailability::Pinned {
            return Err(Rejection::new(
                409,
                "RSA key already belongs to another epoch",
            ));
        }
        let mut config = Epoch {
            epoch,
            spki: key.spki().to_owned(),
            key_id: key.key_id.clone(),
            opens,
            closes,
            fingerprint: String::new(),
        };
        config.fingerprint = hash_value(&epoch_manifest(d, input.public_key, &config));
        let genesis = History::new(&config.fingerprint);
        initial_mint = plan_mid_epoch_mint(d, &config.fingerprint, genesis, input.capacity)?;
        config
    };
    let (activation, seal_outgoing) = match request.activation {
        EpochActivation::RegisterOnly => (EpochActivation::RegisterOnly, None),
        EpochActivation::Activate if epoch <= active => (EpochActivation::RegisterOnly, None),
        EpochActivation::Activate => {
            if epoch != active + 1 || !within_window(&config, input.now) {
                return Err(Rejection::new(
                    409,
                    "Epoch cannot cut over outside its validity window",
                ));
            }
            (EpochActivation::Activate, input.active_epoch)
        }
    };
    Ok(EpochPlan {
        config,
        initial_mint,
        activation,
        seal_outgoing,
        pin_read_token_hash,
    })
}

pub struct HistoryUpdate {
    pub sequence: usize,
    pub entry: Value,
    pub checkpoint: Value,
}

fn history_update(
    d: &str,
    fingerprint: &str,
    mut state: History,
    kind: HistoryEntryKind,
    batch: &[String],
    minted: usize,
) -> Result<HistoryUpdate, Rejection> {
    if state.length() >= MAX_ENTRIES {
        return Err(Rejection::new(409, "History capacity reached"));
    }
    let entry = state.entry(d, fingerprint, kind, batch, minted)?;
    state.apply(d, fingerprint, &entry)?;
    Ok(HistoryUpdate {
        sequence: state.length(),
        entry,
        checkpoint: state.checkpoint(d, fingerprint),
    })
}

pub fn plan_mid_epoch_mint(
    d: &str,
    fingerprint: &str,
    state: History,
    capacity: usize,
) -> Result<Option<HistoryUpdate>, Rejection> {
    if !(1..=MAX_LEAVES).contains(&capacity) {
        return Err(Rejection::bad("Invalid max_leaves"));
    }
    if capacity <= state.minted() {
        return Ok(None);
    }
    history_update(d, fingerprint, state, HistoryEntryKind::Mint, &[], capacity).map(Some)
}

pub struct SealPlan {
    pub members: Vec<(usize, String)>,
    pub update: Option<HistoryUpdate>,
    pub checkpoint: Value,
}

pub fn plan_seal(
    d: &str,
    fingerprint: &str,
    state: History,
    shuffled_batch: Vec<String>,
) -> Result<SealPlan, Rejection> {
    if shuffled_batch.is_empty() {
        return Ok(SealPlan {
            members: Vec::new(),
            update: None,
            checkpoint: state.checkpoint(d, fingerprint),
        });
    }
    let first = state.members().len();
    let minted = state.minted();
    let update = history_update(
        d,
        fingerprint,
        state,
        HistoryEntryKind::Append,
        &shuffled_batch,
        minted,
    )?;
    let members = shuffled_batch
        .into_iter()
        .enumerate()
        .map(|(i, member)| (first + i, member))
        .collect();
    Ok(SealPlan {
        members,
        checkpoint: update.checkpoint.clone(),
        update: Some(update),
    })
}

#[derive(Clone, Copy)]
pub struct AdminRequest<'a> {
    pub scope: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub timestamp: &'a str,
    pub nonce: &'a str,
    pub body: &'a [u8],
    pub signature: &'a str,
}

pub const ADMIN_WINDOW: i64 = 300;

pub fn admin_payload(request: AdminRequest<'_>) -> Value {
    json!([
        "proxeny-admin-v1",
        request.scope,
        request.method,
        request.path,
        request.timestamp,
        request.nonce,
        digest(request.body)
    ])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceState {
    Fresh,
    Seen,
}

pub fn validate_signed_admin_request(
    request: AdminRequest<'_>,
    key: &str,
    now: i64,
    nonce_state: NonceState,
) -> Result<i64, Rejection> {
    let denied = Rejection::new(403, "Invalid or expired administrator signature");
    let Some(timestamp) = request
        .timestamp
        .parse::<i64>()
        .ok()
        .filter(|n| valid_epoch(*n))
    else {
        return Err(denied);
    };
    if !canonical_decimal(request.timestamp) || now.abs_diff(timestamp) > ADMIN_WINDOW as u64 {
        return Err(denied);
    }
    if !is_hex(request.nonce, 16) || !verify_value(key, &admin_payload(request), request.signature)
    {
        return Err(denied);
    }
    if nonce_state == NonceState::Seen {
        return Err(Rejection::new(403, "Administrator nonce already used"));
    }
    Ok(timestamp + ADMIN_WINDOW)
}

#[derive(Clone, serde::Serialize)]
pub struct Envelope {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephem_pub: Option<String>,
    pub iv_hex: String,
    pub ciphertext_hex: String,
}

pub const HYBRID_KEM_CIPHERTEXT_BYTES: usize = 1120;

#[derive(Clone, Copy)]
pub(crate) enum EnvelopeKind {
    Symmetric,
    Ephemeral,
}

fn is_valid_ephem_pub(raw: &str) -> bool {
    let non_zero = |slice: &str| slice.as_bytes().iter().any(|ch| *ch != b'0');
    if is_hex(raw, 32) {
        return non_zero(raw);
    }
    if is_hex(raw, HYBRID_KEM_CIPHERTEXT_BYTES) {
        // X-Wing appends the 32-byte X25519 ephemeral public key at bytes [1088..1120].
        return non_zero(&raw[(1088 * 2)..]);
    }
    false
}

pub(crate) fn validate_envelope(
    body: &Value,
    allowed_padded_sizes: &[usize],
    kind: EnvelopeKind,
) -> Result<Envelope, Rejection> {
    let iv = body["iv_hex"]
        .as_str()
        .filter(|s| is_hex(s, 12))
        .ok_or(Rejection::bad("Invalid encrypted envelope IV"))?;
    let ciphertext = body["ciphertext_hex"]
        .as_str()
        .filter(|s| {
            allowed_padded_sizes
                .iter()
                .any(|&size| is_hex(s, size + 16))
        })
        .ok_or(Rejection::bad("Invalid encrypted envelope ciphertext"))?;
    let ephem_pub = match kind {
        EnvelopeKind::Ephemeral => {
            let key = body["ephem_pub"]
                .as_str()
                .filter(|s| is_valid_ephem_pub(s))
                .ok_or(Rejection::bad("Invalid encrypted envelope ephemeral key"))?;
            Some(key.to_owned())
        }
        EnvelopeKind::Symmetric => None,
    };
    Ok(Envelope {
        ephem_pub,
        iv_hex: iv.to_owned(),
        ciphertext_hex: ciphertext.to_owned(),
    })
}

pub fn package_hash(envelope: &Envelope) -> String {
    hash_value(&json!([
        "intro-pkg-v1",
        envelope.ephem_pub,
        envelope.iv_hex,
        envelope.ciphertext_hex
    ]))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Requester,
    Responder,
}

impl Role {
    pub fn parse(value: &Value) -> Result<Self, Rejection> {
        match value.as_str() {
            Some("requester") => Ok(Self::Requester),
            Some("responder") => Ok(Self::Responder),
            _ => Err(Rejection::bad("Invalid introduction")),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Requester => "requester",
            Self::Responder => "responder",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            Self::Requester => 0,
            Self::Responder => 1,
        }
    }
}

#[derive(Default)]
pub struct IntroParty {
    pub public_key: String,
    pub package: Option<Envelope>,
    pub hash: Option<String>,
    pub accepted: bool,
    pub acked: bool,
}

pub struct Intro {
    pub hid: String,
    pub epoch: i64,
    pub parties: [IntroParty; 2],
    pub committed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Deposit {
    Noop,
    Update,
    Insert,
}

pub fn decide_intro_deposit(
    existing: Option<&Intro>,
    role: Role,
    keys: [&str; 2],
    hash: &str,
) -> Result<Deposit, Rejection> {
    if !valid_public_key(keys[0]) || !valid_public_key(keys[1]) || keys[0] == keys[1] {
        return Err(Rejection::bad("Invalid introduction keys"));
    }
    let Some(row) = existing else {
        return Ok(Deposit::Insert);
    };
    if row.parties[0].public_key != keys[0] || row.parties[1].public_key != keys[1] {
        return Err(Rejection::new(409, "Introduction keys do not match"));
    }
    match row.parties[role.index()].hash.as_deref() {
        Some(saved) if saved == hash => Ok(Deposit::Noop),
        Some(_) => Err(Rejection::new(
            409,
            "A package was already deposited for this role",
        )),
        None => Ok(Deposit::Update),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntroAction {
    Accept,
    Ack,
}

pub fn decide_intro_action(
    row: Option<Intro>,
    role: Role,
    action: IntroAction,
    signature_valid: impl FnOnce(&Intro) -> bool,
) -> Result<Intro, Rejection> {
    let Some(mut row) = row.filter(|r| r.parties.iter().all(|p| p.hash.is_some())) else {
        return Err(Rejection::new(409, "Both parties must deposit first"));
    };
    if !signature_valid(&row) {
        return Err(Rejection::new(403, "Invalid introduction signature"));
    }
    let own = role.index();
    let peer = 1 - own;
    match action {
        IntroAction::Ack => {
            if !row.committed {
                return Err(Rejection::new(409, "Both parties must accept first"));
            }
            row.parties[own].acked = true;
            row.parties[peer].package = None;
        }
        IntroAction::Accept => {
            row.parties[own].accepted = true;
            row.committed = row.parties[peer].accepted;
        }
    }
    Ok(row)
}

pub fn intro_action_payload(d: &str, role: Role, action: IntroAction, row: &Intro) -> Value {
    let epoch = row.epoch.to_string();
    let role = role.label();
    match action {
        IntroAction::Ack => json!(["intro-ack-v1", d, epoch, row.hid, role]),
        IntroAction::Accept => json!([
            "intro-accept-v1",
            d,
            epoch,
            row.hid,
            role,
            row.parties[0].hash,
            row.parties[1].hash
        ]),
    }
}

pub fn format_intro_status(row: &Intro) -> Value {
    let [req, resp] = &row.parties;
    let mut status = json!({
        "hid": row.hid, "epoch": row.epoch,
        "has_req_deposit": req.hash.is_some(), "has_resp_deposit": resp.hash.is_some(),
        "req_pkg_hash": req.hash, "resp_pkg_hash": resp.hash,
        "req_accepted": u8::from(req.accepted), "resp_accepted": u8::from(resp.accepted),
        "committed": u8::from(row.committed), "req_acked": u8::from(req.acked), "resp_acked": u8::from(resp.acked),
    });
    if row.committed {
        for (name, party) in [("req_package", req), ("resp_package", resp)] {
            if let Some(package) = &party.package {
                status[name] = json!(package);
            }
        }
    }
    status
}

pub fn signal(value: &Value) -> String {
    let bytes = Sha256::digest(canonical(value));
    let mut limbs = [0u64; 4];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.rchunks_exact(8)) {
        *limb = u64::from_be_bytes(chunk.try_into().expect("eight-byte limb"));
    }
    BigInt::new(limbs).to_string()
}

#[derive(Clone, Copy)]
pub(crate) enum RateLimitKind {
    Comment,
    Request,
    Respond,
    Enter,
    PollCreate,
    Post,
}

impl RateLimitKind {
    const fn policy(self) -> (&'static str, i64) {
        match self {
            Self::Comment => ("comment", 30),
            Self::Request => ("request", 4),
            Self::Respond => ("respond", 8),
            Self::Enter => ("enter", 8),
            Self::PollCreate => ("poll_create", 8),
            Self::Post => ("post", 8),
        }
    }
}

pub(crate) fn rate_limit(
    body: &Value,
    d: &str,
    kind: RateLimitKind,
    epoch: EpochNumber,
    period: &str,
    payload_digest: &str,
) -> Result<(String, String), Rejection> {
    if body["period"] != period {
        return Err(Rejection::bad("Invalid UTC period"));
    }
    let (kind, slot_limit) = kind.policy();
    let slot = integer(&body["slot"])
        .filter(|slot| (0..slot_limit).contains(slot))
        .ok_or(Rejection::bad("Invalid slot"))?;
    let epoch = epoch.get().to_string();
    let scope = signal(&json!([
        "intro-scope-v2",
        d,
        epoch,
        kind,
        period,
        slot.to_string()
    ]));
    let message = signal(&json!(["intro-msg-v2", d, epoch, kind, payload_digest]));
    Ok((scope, message))
}

pub struct ProofStatement {
    pub root: Fr,
    pub nullifier: Fr,
    pub points: [Fq; 8],
}

pub fn active_epoch(epoch: i64, current: Option<i64>) -> Result<(), Rejection> {
    if !valid_epoch(epoch) || Some(epoch) != current {
        return Err(Rejection::new(409, "Epoch is not active"));
    }
    Ok(())
}

pub fn validate_proof_statement(
    proof: &Value,
    sealed_root: &str,
    scope: &str,
    message: &str,
) -> Result<ProofStatement, Rejection> {
    fields(
        proof,
        &[
            "merkleTreeDepth",
            "merkleTreeRoot",
            "nullifier",
            "message",
            "scope",
            "points",
        ],
        &[],
    )?;
    if integer(&proof["merkleTreeDepth"]) != Some(groth16::DEPTH) {
        return Err(Rejection::bad("Invalid Semaphore proof depth"));
    }
    let root_text = text(&proof["merkleTreeRoot"], "Invalid Semaphore proof root")?;
    let root = groth16::scalar(root_text).ok_or(Rejection::bad("Invalid Semaphore proof root"))?;
    let nullifier = proof["nullifier"]
        .as_str()
        .and_then(groth16::scalar)
        .ok_or(Rejection::bad("Invalid Semaphore proof nullifier"))?;
    let invalid_points = Rejection::bad("Invalid Semaphore proof encoding");
    let Some(encoded) = proof["points"]
        .as_array()
        .filter(|points| points.len() == 8)
    else {
        return Err(invalid_points);
    };
    let mut points = [Fq::default(); 8];
    for (output, input) in points.iter_mut().zip(encoded) {
        let Some(coordinate) = input.as_str().and_then(groth16::coordinate) else {
            return Err(invalid_points);
        };
        *output = coordinate;
    }
    check_proof_root(root_text, sealed_root)?;
    if proof["scope"] != scope || proof["message"] != message {
        return Err(Rejection::new(
            403,
            "Semaphore proof scope or message does not match",
        ));
    }
    Ok(ProofStatement {
        root,
        nullifier,
        points,
    })
}

pub fn check_proof_root(root: &str, sealed_root: &str) -> Result<(), Rejection> {
    if root == "0" || root != sealed_root {
        return Err(Rejection::new(403, "Proof must use the latest sealed root"));
    }
    Ok(())
}

pub fn nullifier_text(value: Fr) -> String {
    value.into_bigint().to_string()
}

pub fn aggregate_poll_tallies(mut polls: Vec<Value>, votes: &[(String, usize, u64)]) -> Vec<Value> {
    let mut by_id = std::collections::BTreeMap::new();
    for (index, poll) in polls.iter_mut().enumerate() {
        let count = usize::try_from(
            poll["option_count"]
                .as_u64()
                .expect("stored poll option count"),
        )
        .expect("option count fits usize");
        by_id.insert(
            poll["poll_id"].as_str().expect("stored poll ID").to_owned(),
            index,
        );
        poll["tallies"] = json!(vec![0; count]);
        poll["total_votes"] = json!(0);
    }
    for (id, option, count) in votes {
        if let Some(index) = by_id.get(id) {
            let poll = &mut polls[*index];
            poll["tallies"][*option] = json!(count);
            poll["total_votes"] = json!(poll["total_votes"].as_u64().expect("tally total") + count);
        }
    }
    polls
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{public_key, sign_value};
    use ed25519_dalek::SigningKey;

    #[test]
    fn redemption_first_match_before_expiry_capacity_and_signature() {
        let config = Epoch {
            epoch: 1,
            spki: "".into(),
            key_id: "".into(),
            opens: 11,
            closes: 20,
            fingerprint: "f".into(),
        };
        let mut input = RedemptionInput {
            access: WriteAccess::Writable,
            active_epoch: Some(2),
            config: &config,
            now: 20,
            enrollment: Enrollment::Pending { token_hash: "same" },
            token_hash: "same",
            token_spend: TokenSpend::Spent,
            spent_count: 2,
            capacity: 2,
        };
        let never = || panic!("signature must be evaluated last");
        assert_eq!(decide_redemption(input, never), Ok(Redemption::Retry));
        input.enrollment = Enrollment::Pending {
            token_hash: "other",
        };
        assert_eq!(
            decide_redemption(input, never),
            Ok(Redemption::AlreadyEnrolled)
        );
        input.enrollment = Enrollment::Missing;
        assert_eq!(decide_redemption(input, never), Ok(Redemption::Used));
        input.token_spend = TokenSpend::Unspent;
        assert_eq!(decide_redemption(input, never), Ok(Redemption::Invalid));
        input.active_epoch = Some(1);
        input.now = config.opens;
        assert_eq!(decide_redemption(input, never), Ok(Redemption::Invalid));
        input.capacity = 3;
        assert_eq!(decide_redemption(input, || false), Ok(Redemption::Invalid));
        assert_eq!(decide_redemption(input, || true), Ok(Redemption::Accept));
        input.access = WriteAccess::Paused;
        assert_eq!(decide_redemption(input, never).unwrap_err().status, 402);
    }

    #[test]
    fn mint_extends_checkpoint_and_seal_preserves_caller_order() {
        let mut state = History::new("f");
        let mint = plan_mid_epoch_mint("d", "f", state.clone(), 2)
            .unwrap()
            .unwrap();
        state.apply("d", "f", &mint.entry).unwrap();
        let seal = plan_seal("d", "f", state.clone(), vec!["5".into(), "4".into()]).unwrap();
        assert_eq!(seal.members, [(0, "5".into()), (1, "4".into())]);
        let append = seal.update.unwrap();
        state.apply("d", "f", &append.entry).unwrap();
        let mint = plan_mid_epoch_mint("d", "f", state.clone(), 3)
            .unwrap()
            .unwrap();
        assert_eq!(mint.sequence, 3);
        assert_eq!(mint.entry[5], append.checkpoint[5]);
        assert_eq!(mint.entry[6], "mint");
        assert_eq!(mint.checkpoint[6], seal.checkpoint[6]);
        assert_eq!(mint.checkpoint[7], "2");
        assert_eq!(mint.checkpoint[8], "3");
        assert!(
            plan_mid_epoch_mint("d", "f", state.clone(), 1)
                .unwrap()
                .is_none()
        );
        let empty = plan_seal("d", "f", state, vec![]).unwrap();
        assert!(empty.update.is_none());
        assert_eq!(empty.checkpoint, append.checkpoint);
    }

    #[test]
    fn intro_releases_packages_only_after_mutual_accept_and_ack_removes_peer() {
        let keys = [
            public_key(&SigningKey::from_bytes(&[1; 32])),
            public_key(&SigningKey::from_bytes(&[2; 32])),
        ];
        let keys = keys.each_ref().map(String::as_str);
        let role = Role::Requester;
        assert_eq!(
            decide_intro_deposit(None, role, keys, "pkg"),
            Ok(Deposit::Insert)
        );
        let package = Envelope {
            ephem_pub: Some("key".into()),
            iv_hex: "iv".into(),
            ciphertext_hex: "ct".into(),
        };
        let row = Intro {
            hid: "hid".into(),
            epoch: 1,
            committed: false,
            parties: keys.map(|key| IntroParty {
                public_key: key.into(),
                package: Some(package.clone()),
                hash: Some("pkg".into()),
                ..IntroParty::default()
            }),
        };
        assert_eq!(
            decide_intro_deposit(Some(&row), role, keys, "pkg"),
            Ok(Deposit::Noop)
        );
        assert!(decide_intro_deposit(Some(&row), role, keys, "different").is_err());
        let row = decide_intro_action(Some(row), role, IntroAction::Accept, |_| true).unwrap();
        assert!(format_intro_status(&row).get("req_package").is_none());
        let row =
            decide_intro_action(Some(row), Role::Responder, IntroAction::Accept, |_| true).unwrap();
        assert!(format_intro_status(&row).get("req_package").is_some());
        assert!(format_intro_status(&row).get("resp_package").is_some());
        let row = decide_intro_action(Some(row), role, IntroAction::Ack, |_| true).unwrap();
        assert!(format_intro_status(&row).get("resp_package").is_none());
        assert!(format_intro_status(&row).get("req_package").is_some());
        assert_eq!(row.parties[1].hash.as_deref(), Some("pkg"));
    }

    #[test]
    fn admin_request_binds_scope_path_and_raw_body_and_rejects_replay() {
        let key = SigningKey::from_bytes(&[3; 32]);
        let pubkey = public_key(&key);
        let mut req = AdminRequest {
            scope: "steward:alpha",
            method: "POST",
            path: "/v1/admin/seal",
            timestamp: "12345",
            nonce: "12345678123456781234567812345678",
            body: b"{\"epoch\":1}",
            signature: "",
        };
        let sig = sign_value(&key, &admin_payload(req));
        req.signature = &sig;
        assert_eq!(
            validate_signed_admin_request(req, &pubkey, 12345, NonceState::Fresh),
            Ok(12645)
        );
        assert_eq!(
            validate_signed_admin_request(req, &pubkey, 12645, NonceState::Fresh),
            Ok(12645)
        );
        assert!(validate_signed_admin_request(req, &pubkey, 12646, NonceState::Fresh).is_err());
        assert!(validate_signed_admin_request(req, &pubkey, 12345, NonceState::Seen).is_err());
        for modified in [
            AdminRequest {
                scope: "steward:beta",
                ..req
            },
            AdminRequest {
                path: "/v1/admin/epochs",
                ..req
            },
            AdminRequest {
                body: b"{ \"epoch\":1}",
                ..req
            },
        ] {
            assert!(
                validate_signed_admin_request(modified, &pubkey, 12345, NonceState::Fresh).is_err()
            );
        }
    }

    #[test]
    fn poll_tallies_keep_unvoted_options_and_ignore_hidden_polls() {
        let polls = vec![json!({"poll_id": "a", "option_count": 3})];
        let counts = [
            ("a".into(), 0, 2),
            ("a".into(), 2, 3),
            ("hidden".into(), 0, 8),
        ];
        let result = aggregate_poll_tallies(polls, &counts);
        assert_eq!(result[0]["tallies"], json!([2, 0, 3]));
        assert_eq!(result[0]["total_votes"], 5);
    }
}

#[cfg(test)]
mod read_token_tests {
    use super::*;

    const TOKEN: &str = "dced6132556620c5b4a851204aa7a72b160f3449a571a605ef1b0c691d9db730";
    const HASH: &str = "096924ca3f36f9ecea7cc07c6b9fcc4c46290fc11b2e6fe14069d17dd8849c0d";

    #[test]
    fn read_token_matches_the_sdk_vector_and_hashes_raw_bytes() {
        assert_eq!(
            hash_value(&json!(["proxeny-read-v1", "sample", "1", "ab".repeat(32)])),
            TOKEN
        );
        assert_eq!(digest(&unhex::<32>(TOKEN).unwrap()), HASH);
        assert_eq!(ReadTokenHash::parse(HASH).unwrap().to_hex(), HASH);
        assert_eq!(
            verify_read_token(ReadTokenHeader::Present(TOKEN), Some(HASH)),
            Ok(())
        );
        assert_eq!(
            verify_read_token(
                ReadTokenHeader::Present(TOKEN),
                Some(&digest(TOKEN.as_bytes()))
            ),
            Err(Rejection::new(401, "Invalid read token"))
        );
    }

    #[test]
    fn read_token_rejects_missing_duplicate_malformed_and_unpinned() {
        for pinned in [None, Some(HASH)] {
            assert_eq!(
                verify_read_token(ReadTokenHeader::Missing, pinned),
                Err(Rejection::new(401, "Read token required"))
            );
            assert_eq!(
                verify_read_token(ReadTokenHeader::Duplicate, pinned),
                Err(Rejection::new(401, "Duplicate read token header"))
            );
            for raw in [
                String::new(),
                "ab".repeat(31),
                "ab".repeat(33),
                TOKEN.to_uppercase(),
                format!(" {TOKEN}"),
                format!("{TOKEN}\n"),
                "gg".repeat(32),
                format!("{TOKEN},{TOKEN}"),
            ] {
                assert!(ReadTokenHash::parse(&raw).is_err());
                assert_eq!(
                    verify_read_token(ReadTokenHeader::Present(&raw), pinned),
                    Err(Rejection::new(401, "Invalid read token"))
                );
            }
        }
        assert_eq!(
            verify_read_token(ReadTokenHeader::Present(TOKEN), None),
            Err(Rejection::new(401, "Read token required"))
        );
        assert_eq!(
            verify_read_token(ReadTokenHeader::Present(TOKEN), Some("corrupt")),
            Err(Rejection::new(401, "Invalid read token"))
        );
        // A difference in any byte must reject, including the final byte.
        for index in 0..32 {
            let mut changed = unhex::<32>(HASH).unwrap();
            changed[index] ^= 1;
            assert_eq!(
                verify_read_token(ReadTokenHeader::Present(TOKEN), Some(&hex::encode(changed))),
                Err(Rejection::new(401, "Invalid read token"))
            );
        }
    }

    fn registration() -> Value {
        let rsa: Value = serde_json::from_str(include_str!("../fixtures/rsa-pss.json")).unwrap();
        json!({"epoch": 1, "spki": rsa["spki"], "opens": 100, "closes": 200,
            "read_token_hash": HASH})
    }

    fn plan(
        body: &Value,
        existing: Option<Epoch>,
        pinned: Option<&str>,
    ) -> Result<EpochPlan, Rejection> {
        let request = EpochRegistrationRequest::parse(body)?;
        plan_epoch_registration(EpochRegistration {
            deployment: "sample",
            public_key: &"01".repeat(32),
            active_epoch: None,
            existing,
            existing_read_token_hash: pinned.map(str::to_owned),
            request: &request,
            now: 150,
            key_availability: EpochKeyAvailability::Available,
            capacity: 2,
        })
    }

    #[test]
    fn new_epochs_require_a_canonical_read_token_hash_without_publishing_it() {
        let mut body = registration();
        let registered = plan(&body, None, None).unwrap();
        assert_eq!(registered.pin_read_token_hash.as_deref(), Some(HASH));
        assert!(
            !serde_json::to_string(&registered.config)
                .unwrap()
                .contains(HASH)
        );
        assert!(
            !epoch_manifest("sample", "key", &registered.config)
                .to_string()
                .contains(HASH)
        );
        body.as_object_mut().unwrap().remove("read_token_hash");
        assert_eq!(
            plan(&body, None, None).err(),
            Some(Rejection::bad("Epoch requires read token hash"))
        );
        for invalid in [
            Value::Null,
            json!(1),
            json!(true),
            json!(""),
            json!("ab".repeat(31)),
            json!("ab".repeat(33)),
            json!(HASH.to_uppercase()),
            json!("gg".repeat(32)),
        ] {
            body["read_token_hash"] = invalid;
            assert_eq!(
                plan(&body, None, None).err(),
                Some(Rejection::bad("Epoch requires read token hash"))
            );
        }
    }

    #[test]
    fn existing_epochs_keep_the_pin_and_legacy_epochs_can_pin_once() {
        let existing = plan(&registration(), None, None).unwrap().config;
        for body in [
            json!({"epoch": 1}),
            json!({"epoch": 1, "read_token_hash": HASH}),
        ] {
            let retry = plan(&body, Some(existing.clone()), Some(HASH)).unwrap();
            assert_eq!(retry.pin_read_token_hash, None);
        }
        for hash in [json!("00".repeat(32)), json!("bad"), Value::Null] {
            assert_eq!(
                plan(
                    &json!({"epoch": 1, "read_token_hash": hash}),
                    Some(existing.clone()),
                    Some(HASH)
                )
                .err(),
                Some(Rejection::new(
                    409,
                    "Epoch read token hash is already pinned"
                ))
            );
        }
        let legacy = plan(&json!({"epoch": 1}), Some(existing.clone()), None).unwrap();
        assert_eq!(legacy.pin_read_token_hash, None);
        let pinned = plan(
            &json!({"epoch": 1, "read_token_hash": HASH}),
            Some(existing.clone()),
            None,
        )
        .unwrap();
        assert_eq!(pinned.pin_read_token_hash.as_deref(), Some(HASH));
        assert!(pinned.initial_mint.is_none());
        assert_eq!(
            plan(
                &json!({"epoch": 1, "read_token_hash": "bad"}),
                Some(existing),
                None
            )
            .err(),
            Some(Rejection::bad("Epoch requires read token hash"))
        );
    }
}
