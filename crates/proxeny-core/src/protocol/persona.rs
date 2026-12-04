use serde_json::{Value, json};

use crate::{
    Rejection,
    crypto::{Ed25519PubKey, digest, hash_value, unhex, verify_value},
    protocol::{self, Envelope, EnvelopeKind, EpochNumber, community::ProofWrite},
};

pub const MAX_PERSONA_SLOTS: usize = 2;
pub const PERSONA_SIZE: usize = 256;
pub const PERSONA_PQ_SIZE: usize = 2048;
pub const PERSONA_SIZES: &[usize] = &[PERSONA_SIZE, PERSONA_PQ_SIZE];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonaStatus {
    Active,
    Burned,
    Muted,
}

impl PersonaStatus {
    pub fn parse(raw: &str) -> Result<Self, Rejection> {
        match raw {
            "active" => Ok(Self::Active),
            "burned" => Ok(Self::Burned),
            "muted" => Ok(Self::Muted),
            _ => Err(Rejection::bad("Invalid persona status")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Burned => "burned",
            Self::Muted => "muted",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonaSlot {
    Primary = 0,
    Rotation = 1,
}

impl PersonaSlot {
    pub fn parse(raw: &Value) -> Result<Self, Rejection> {
        match protocol::integer(raw) {
            Some(0) => Ok(Self::Primary),
            Some(1) => Ok(Self::Rotation),
            _ => Err(Rejection::bad("Invalid persona slot")),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "0",
            Self::Rotation => "1",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonaPkHash(String);

impl PersonaPkHash {
    pub fn parse(raw: &str) -> Result<Self, Rejection> {
        unhex::<32>(raw).ok_or(Rejection::bad("Invalid persona public key hash"))?;
        Ok(Self(raw.to_owned()))
    }

    pub fn from_key(key: &Ed25519PubKey) -> Self {
        Self(digest(
            &unhex::<32>(key.as_str()).expect("validated public key"),
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleHash(String);

impl HandleHash {
    pub fn parse(raw: &str) -> Result<Self, Rejection> {
        unhex::<32>(raw).ok_or(Rejection::bad("Invalid handle hash"))?;
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn persona_key(body: &Value) -> Result<Ed25519PubKey, Rejection> {
    protocol::text(&body["persona_pk"], "Invalid persona public key")?
        .parse()
        .map_err(|_| Rejection::bad("Invalid persona public key"))
}

fn verify_signature(body: &Value, key: &Ed25519PubKey, value: &Value) -> Result<(), Rejection> {
    if !verify_value(
        key.as_str(),
        value,
        body["persona_sig"].as_str().unwrap_or_default(),
    ) {
        return Err(Rejection::new(403, "Invalid persona signature"));
    }
    Ok(())
}

fn persona_epoch(body: &Value, active: Option<i64>) -> Result<EpochNumber, Rejection> {
    let epoch = protocol::epoch(&body["epoch"])?;
    protocol::active_epoch(epoch.get(), active)?;
    Ok(epoch)
}

fn proof_write<'a>(
    body: &'a Value,
    deployment: &str,
    epoch: EpochNumber,
    slot: PersonaSlot,
    message: &Value,
) -> ProofWrite<'a> {
    ProofWrite::new(
        epoch,
        &body["proof"],
        protocol::signal(&json!([
            "proxeny-persona-slot-v1",
            deployment,
            epoch.get().to_string(),
            slot.as_str()
        ])),
        protocol::signal(message),
    )
}

pub struct PersonaClaim<'a> {
    pub persona_pk_hash: PersonaPkHash,
    pub handle_hash: HandleHash,
    pub envelope: Envelope,
    pub proof: ProofWrite<'a>,
}

impl<'a> PersonaClaim<'a> {
    pub fn parse(
        body: &'a Value,
        deployment: &str,
        active: Option<i64>,
    ) -> Result<Self, Rejection> {
        protocol::fields(
            body,
            &[
                "epoch",
                "slot",
                "persona_pk",
                "handle_hash",
                "iv_hex",
                "ciphertext_hex",
                "persona_sig",
                "proof",
            ],
            &[],
        )?;
        let epoch = persona_epoch(body, active)?;
        let slot = PersonaSlot::parse(&body["slot"])?;
        let key = persona_key(body)?;
        let persona_pk_hash = PersonaPkHash::from_key(&key);
        let handle_hash =
            HandleHash::parse(protocol::text(&body["handle_hash"], "Invalid handle hash")?)?;
        let envelope = protocol::validate_envelope(body, PERSONA_SIZES, EnvelopeKind::Symmetric)?;
        let ciphertext_digest =
            digest(&hex::decode(&envelope.ciphertext_hex).expect("validated envelope"));
        verify_signature(
            body,
            &key,
            &json!([
                "proxeny-persona-claim-sig-v1",
                deployment,
                epoch.get().to_string(),
                key.as_str(),
                handle_hash.as_str(),
                ciphertext_digest
            ]),
        )?;
        let proof = proof_write(
            body,
            deployment,
            epoch,
            slot,
            &json!([
                "proxeny-persona-claim-v1",
                deployment,
                epoch.get().to_string(),
                persona_pk_hash.as_str(),
                handle_hash.as_str(),
                ciphertext_digest
            ]),
        );
        Ok(Self {
            persona_pk_hash,
            handle_hash,
            envelope,
            proof,
        })
    }
}

pub struct PersonaActivation<'a> {
    pub persona_pk_hash: PersonaPkHash,
    pub proof: ProofWrite<'a>,
}

impl<'a> PersonaActivation<'a> {
    pub fn parse(
        body: &'a Value,
        deployment: &str,
        active: Option<i64>,
    ) -> Result<Self, Rejection> {
        protocol::fields(
            body,
            &["epoch", "slot", "persona_pk", "persona_sig", "proof"],
            &[],
        )?;
        let epoch = persona_epoch(body, active)?;
        let slot = PersonaSlot::parse(&body["slot"])?;
        let key = persona_key(body)?;
        let persona_pk_hash = PersonaPkHash::from_key(&key);
        verify_signature(
            body,
            &key,
            &json!([
                "proxeny-persona-activate-v1",
                deployment,
                epoch.get().to_string(),
                key.as_str()
            ]),
        )?;
        let proof = proof_write(
            body,
            deployment,
            epoch,
            slot,
            &json!([
                "proxeny-persona-activate-v1",
                deployment,
                epoch.get().to_string(),
                persona_pk_hash.as_str()
            ]),
        );
        Ok(Self {
            persona_pk_hash,
            proof,
        })
    }
}

pub struct PersonaBurn {
    pub persona_pk_hash: PersonaPkHash,
}

impl PersonaBurn {
    pub fn parse(body: &Value, deployment: &str) -> Result<Self, Rejection> {
        protocol::fields(body, &["persona_pk", "persona_sig"], &[])?;
        let key = persona_key(body)?;
        verify_signature(
            body,
            &key,
            &json!(["proxeny-persona-burn-v1", deployment, key.as_str()]),
        )?;
        Ok(Self {
            persona_pk_hash: PersonaPkHash::from_key(&key),
        })
    }
}

pub struct MutePersonaRequest {
    pub persona_pk_hash: PersonaPkHash,
}

impl MutePersonaRequest {
    pub fn parse(body: &Value) -> Result<Self, Rejection> {
        protocol::fields(body, &["persona_pk_hash"], &[])?;
        Ok(Self {
            persona_pk_hash: PersonaPkHash::parse(protocol::text(
                &body["persona_pk_hash"],
                "Invalid persona public key hash",
            )?)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PostingPolicy {
    #[default]
    HandleRequired,
    AllowAnonymous,
}

impl PostingPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HandleRequired => "handle_required",
            Self::AllowAnonymous => "allow_anonymous",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, Rejection> {
        match raw {
            "handle_required" => Ok(Self::HandleRequired),
            "allow_anonymous" => Ok(Self::AllowAnonymous),
            _ => Err(Rejection::bad("Invalid posting policy")),
        }
    }
}

pub struct PostingPolicyRequest {
    pub posting_policy: PostingPolicy,
}

impl PostingPolicyRequest {
    pub fn parse(body: &Value) -> Result<Self, Rejection> {
        protocol::fields(body, &["posting_policy"], &[])?;
        let raw = protocol::text(&body["posting_policy"], "Invalid posting policy")?;
        Ok(Self {
            posting_policy: PostingPolicy::parse(raw)?,
        })
    }
}

pub const fn decide_post_attribution(
    policy: PostingPolicy,
    kind: super::community::ObjectKind,
    persona_pk_hash: Option<&str>,
) -> Result<(), Rejection> {
    use super::community::ObjectKind;

    match (policy, kind, persona_pk_hash) {
        (PostingPolicy::HandleRequired, ObjectKind::Board | ObjectKind::Comment, None) => Err(
            Rejection::new(403, "A handle is required to post in this community"),
        ),
        _ => Ok(()),
    }
}

const fn require_active(status: Option<PersonaStatus>) -> Result<(), Rejection> {
    match status {
        None => Err(Rejection::new(404, "Persona not found")),
        Some(PersonaStatus::Burned) => Err(Rejection::new(403, "Persona is burned")),
        Some(PersonaStatus::Muted) => Err(Rejection::new(403, "Persona is muted")),
        Some(PersonaStatus::Active) => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochPresence {
    ActiveInEpoch,
    InactiveInEpoch,
}

pub fn decide_persona_activation(
    status: Option<PersonaStatus>,
    presence: EpochPresence,
) -> Result<(), Rejection> {
    require_active(status)?;
    match presence {
        EpochPresence::ActiveInEpoch => {
            Err(Rejection::new(409, "Persona already active in this epoch"))
        }
        EpochPresence::InactiveInEpoch => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonaBurnDecision {
    TransitionToBurned,
    AlreadyBurned,
}

pub const fn decide_persona_burn(
    status: Option<PersonaStatus>,
) -> Result<PersonaBurnDecision, Rejection> {
    match status {
        None => Err(Rejection::new(404, "Persona not found")),
        Some(PersonaStatus::Active | PersonaStatus::Muted) => {
            Ok(PersonaBurnDecision::TransitionToBurned)
        }
        Some(PersonaStatus::Burned) => Ok(PersonaBurnDecision::AlreadyBurned),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonaMuteDecision {
    TransitionToMuted,
    AlreadyMuted,
}

pub const fn decide_persona_mute(
    status: Option<PersonaStatus>,
) -> Result<PersonaMuteDecision, Rejection> {
    match status {
        None => Err(Rejection::new(404, "Persona not found")),
        Some(PersonaStatus::Active) => Ok(PersonaMuteDecision::TransitionToMuted),
        Some(PersonaStatus::Muted) => Ok(PersonaMuteDecision::AlreadyMuted),
        Some(PersonaStatus::Burned) => Err(Rejection::new(409, "Persona is burned")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonaUnmuteDecision {
    TransitionToActive,
    AlreadyActive,
}

pub const fn decide_persona_unmute(
    status: Option<PersonaStatus>,
) -> Result<PersonaUnmuteDecision, Rejection> {
    match status {
        None => Err(Rejection::new(404, "Persona not found")),
        Some(PersonaStatus::Muted) => Ok(PersonaUnmuteDecision::TransitionToActive),
        Some(PersonaStatus::Active) => Ok(PersonaUnmuteDecision::AlreadyActive),
        Some(PersonaStatus::Burned) => Err(Rejection::new(409, "Persona is burned")),
    }
}

pub fn decide_persona_post(
    status: Option<PersonaStatus>,
    presence: EpochPresence,
) -> Result<(), Rejection> {
    require_active(status)?;
    match presence {
        EpochPresence::ActiveInEpoch => Ok(()),
        EpochPresence::InactiveInEpoch => {
            Err(Rejection::new(403, "Persona is not active in this epoch"))
        }
    }
}

pub fn board_persona_signature_value(
    deployment: &str,
    epoch: EpochNumber,
    post_id: &str,
    ciphertext_digest: &str,
) -> Value {
    json!([
        "proxeny-board-persona-v1",
        deployment,
        epoch.get().to_string(),
        post_id,
        ciphertext_digest
    ])
}

pub fn board_persona_payload_digest(
    post_id: &str,
    hash: &PersonaPkHash,
    ciphertext_digest: &str,
) -> String {
    hash_value(&json!([
        "proxeny-board-post-v1",
        post_id,
        hash.as_str(),
        ciphertext_digest
    ]))
}

pub fn verify_board_persona(
    body: &Value,
    deployment: &str,
    epoch: EpochNumber,
    post_id: &str,
    ciphertext_digest: &str,
) -> Result<Option<PersonaPkHash>, Rejection> {
    match (body.get("persona_pk"), body.get("persona_sig")) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => {
            let key = persona_key(body)?;
            verify_signature(
                body,
                &key,
                &match body.get("edit_pubkey_hash") {
                    Some(hash) => json!([
                        "proxeny-board-persona-v3",
                        deployment,
                        epoch.get().to_string(),
                        post_id,
                        hash,
                        ciphertext_digest
                    ]),
                    None => {
                        board_persona_signature_value(deployment, epoch, post_id, ciphertext_digest)
                    }
                },
            )?;
            Ok(Some(PersonaPkHash::from_key(&key)))
        }
        _ => Err(Rejection::bad("Invalid persona signature")),
    }
}

pub fn verify_comment_persona(
    body: &Value,
    deployment: &str,
    epoch: EpochNumber,
    comment_id: &str,
    ciphertext_digest: &str,
) -> Result<Option<PersonaPkHash>, Rejection> {
    match (body.get("persona_pk"), body.get("persona_sig")) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => {
            let key = persona_key(body)?;
            let value = match body.get("edit_pubkey_hash") {
                Some(edit_hash) => json!([
                    "proxeny-persona-comment-v3",
                    deployment,
                    epoch.get().to_string(),
                    comment_id,
                    body["thread_tag"],
                    ciphertext_digest,
                    edit_hash
                ]),
                None => json!([
                    "proxeny-persona-comment-v1",
                    deployment,
                    epoch.get().to_string(),
                    comment_id,
                    body["thread_tag"],
                    ciphertext_digest
                ]),
            };
            verify_signature(body, &key, &value)?;
            Ok(Some(PersonaPkHash::from_key(&key)))
        }
        _ => Err(Rejection::bad("Invalid persona signature")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{public_key, sign_value};
    use crate::protocol::community::{EncryptedWrite, ObjectKind};
    use ed25519_dalek::SigningKey;

    #[test]
    fn transitions_cover_every_status_and_epoch_membership() {
        use EpochPresence::{ActiveInEpoch, InactiveInEpoch};
        use PersonaStatus::{Active, Burned, Muted};
        for status in [None, Some(Active), Some(Burned), Some(Muted)] {
            for presence in [InactiveInEpoch, ActiveInEpoch] {
                let expected = match (status, presence) {
                    (None, _) => Err(Rejection::new(404, "Persona not found")),
                    (Some(Burned), _) => Err(Rejection::new(403, "Persona is burned")),
                    (Some(Muted), _) => Err(Rejection::new(403, "Persona is muted")),
                    (Some(Active), ActiveInEpoch) => {
                        Err(Rejection::new(409, "Persona already active in this epoch"))
                    }
                    (Some(Active), InactiveInEpoch) => Ok(()),
                };
                assert_eq!(decide_persona_activation(status, presence), expected);
                let expected = match (status, presence) {
                    (None, _) => Err(Rejection::new(404, "Persona not found")),
                    (Some(Burned), _) => Err(Rejection::new(403, "Persona is burned")),
                    (Some(Muted), _) => Err(Rejection::new(403, "Persona is muted")),
                    (Some(Active), InactiveInEpoch) => {
                        Err(Rejection::new(403, "Persona is not active in this epoch"))
                    }
                    (Some(Active), ActiveInEpoch) => Ok(()),
                };
                assert_eq!(decide_persona_post(status, presence), expected);
            }
        }
        assert_eq!(
            decide_persona_burn(None),
            Err(Rejection::new(404, "Persona not found"))
        );
        for status in [Active, Muted] {
            assert_eq!(
                decide_persona_burn(Some(status)),
                Ok(PersonaBurnDecision::TransitionToBurned)
            );
        }
        assert_eq!(
            decide_persona_burn(Some(Burned)),
            Ok(PersonaBurnDecision::AlreadyBurned)
        );
        assert_eq!(
            decide_persona_mute(None),
            Err(Rejection::new(404, "Persona not found"))
        );
        assert_eq!(
            decide_persona_mute(Some(Active)),
            Ok(PersonaMuteDecision::TransitionToMuted)
        );
        assert_eq!(
            decide_persona_mute(Some(Muted)),
            Ok(PersonaMuteDecision::AlreadyMuted)
        );
        assert_eq!(
            decide_persona_mute(Some(Burned)),
            Err(Rejection::new(409, "Persona is burned"))
        );
        assert_eq!(
            decide_persona_unmute(None),
            Err(Rejection::new(404, "Persona not found"))
        );
        assert_eq!(
            decide_persona_unmute(Some(Muted)),
            Ok(PersonaUnmuteDecision::TransitionToActive)
        );
        assert_eq!(
            decide_persona_unmute(Some(Active)),
            Ok(PersonaUnmuteDecision::AlreadyActive)
        );
        assert_eq!(
            decide_persona_unmute(Some(Burned)),
            Err(Rejection::new(409, "Persona is burned"))
        );
        for status in [Active, Burned, Muted] {
            assert_eq!(PersonaStatus::parse(status.as_str()), Ok(status));
        }
        assert!(PersonaStatus::parse("ACTIVE").is_err());
    }

    #[test]
    fn hashes_slots_and_request_fields_are_strict() {
        for raw in [
            "".into(),
            "ab".repeat(31),
            "ab".repeat(33),
            "AB".repeat(32),
            "gg".repeat(32),
            format!("{}\n", "ab".repeat(32)),
        ] {
            assert!(PersonaPkHash::parse(&raw).is_err());
            assert!(HandleHash::parse(&raw).is_err());
            assert!(MutePersonaRequest::parse(&json!({"persona_pk_hash": raw})).is_err());
        }
        let raw = "ab".repeat(32);
        assert_eq!(PersonaPkHash::parse(&raw).unwrap().as_str(), raw);
        assert_eq!(HandleHash::parse(&raw).unwrap().as_str(), raw);
        assert!(MutePersonaRequest::parse(&json!({"persona_pk_hash": raw})).is_ok());
        assert!(MutePersonaRequest::parse(&json!({"persona_pk_hash": raw, "extra": 1})).is_err());
        assert_eq!(PersonaSlot::parse(&json!(0)), Ok(PersonaSlot::Primary));
        assert_eq!(PersonaSlot::parse(&json!(1)), Ok(PersonaSlot::Rotation));
        for raw in [
            json!(-1),
            json!(2),
            json!(0.5),
            json!("0"),
            Value::Null,
            json!(true),
        ] {
            assert!(PersonaSlot::parse(&raw).is_err());
        }
    }

    fn claim(key: &SigningKey) -> Value {
        let pk = public_key(key);
        let hash = "ab".repeat(32);
        let ciphertext = vec![0xcd; PERSONA_SIZE + 16];
        json!({
            "epoch": 1, "slot": 0, "persona_pk": pk, "handle_hash": hash,
            "iv_hex": "ef".repeat(12), "ciphertext_hex": hex::encode(&ciphertext), "proof": {},
            "persona_sig": sign_value(key, &json!(["proxeny-persona-claim-sig-v1", "test", "1", pk, hash, digest(&ciphertext)]))
        })
    }

    #[test]
    fn signatures_bind_claim_activation_and_permanent_burn() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let pk = public_key(&key);
        let body = claim(&key);
        let parsed = PersonaClaim::parse(&body, "test", Some(1)).unwrap();
        assert_eq!(
            parsed.persona_pk_hash.as_str(),
            digest(&key.verifying_key().to_bytes())
        );
        assert!(PersonaClaim::parse(&body, "other", Some(1)).is_err());
        assert!(PersonaClaim::parse(&body, "test", Some(2)).is_err());
        for (field, value) in [
            ("persona_pk", json!("00".repeat(32))),
            ("persona_sig", json!("00".repeat(64))),
            ("handle_hash", json!("ac".repeat(32))),
            ("ciphertext_hex", json!("ce".repeat(PERSONA_SIZE + 16))),
            ("ciphertext_hex", json!("ce".repeat(PERSONA_SIZE))),
            ("iv_hex", json!("ef".repeat(11))),
        ] {
            let mut changed = body.clone();
            changed[field] = value;
            assert!(
                PersonaClaim::parse(&changed, "test", Some(1)).is_err(),
                "{field}"
            );
        }
        let mut activation = json!({"epoch": 1, "slot": 1, "persona_pk": pk, "proof": {},
            "persona_sig": sign_value(&key, &json!(["proxeny-persona-activate-v1", "test", "1", pk]))});
        assert!(PersonaActivation::parse(&activation, "test", Some(1)).is_ok());
        activation["epoch"] = json!(2);
        assert!(PersonaActivation::parse(&activation, "test", Some(2)).is_err());
        activation["persona_sig"] = json!("00".repeat(64));
        assert!(PersonaActivation::parse(&activation, "test", Some(2)).is_err());
        let mut burn = json!({"persona_pk": pk,
            "persona_sig": sign_value(&key, &json!(["proxeny-persona-burn-v1", "test", pk]))});
        assert!(PersonaBurn::parse(&burn, "test").is_ok());
        assert!(PersonaBurn::parse(&burn, "other").is_err());
        burn["persona_sig"] = body["persona_sig"].clone();
        assert!(PersonaBurn::parse(&burn, "test").is_err());
    }

    #[test]
    fn board_persona_is_optional_paired_and_bound_to_post_and_ciphertext() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let pk = public_key(&key);
        let post_id = "ab".repeat(16);
        let ciphertext = vec![0xcd; 4096 + 16];
        let mut body = json!({"epoch": 1, "period": "2026-01-01", "slot": 0, "proof": {},
            "post_id": post_id, "iv_hex": "ef".repeat(12), "ciphertext_hex": hex::encode(&ciphertext)});
        let parse = |body: &Value| {
            EncryptedWrite::parse(ObjectKind::Board, body, "test", "2026-01-01")
                .map(|w| w.persona_pk_hash)
        };
        assert_eq!(parse(&body), Ok(None));
        body["persona_pk"] = json!(pk);
        assert_eq!(
            parse(&body),
            Err(Rejection::bad("Invalid persona signature"))
        );
        body["persona_sig"] = json!(sign_value(
            &key,
            &board_persona_signature_value(
                "test",
                EpochNumber::new(1).unwrap(),
                &post_id,
                &digest(&ciphertext)
            )
        ));
        assert_eq!(
            parse(&body),
            Ok(Some(digest(&key.verifying_key().to_bytes())))
        );
        let signed = body.clone();
        for (field, value) in [
            ("post_id", json!("ac".repeat(16))),
            ("epoch", json!(2)),
            ("ciphertext_hex", json!("ce".repeat(4096 + 16))),
            ("persona_sig", json!("00".repeat(64))),
            ("persona_pk", json!("00".repeat(32))),
        ] {
            let mut changed = signed.clone();
            changed[field] = value;
            assert!(parse(&changed).is_err());
        }
        body.as_object_mut().unwrap().remove("persona_pk");
        assert_eq!(
            parse(&body),
            Err(Rejection::bad("Invalid persona signature"))
        );
        // The same metadata is never accepted on other encrypted object kinds.
        for kind in [ObjectKind::Response, ObjectKind::Mailbox, ObjectKind::Poll] {
            assert!(EncryptedWrite::parse(kind, &signed, "test", "2026-01-01").is_err());
        }
    }

    #[test]
    fn posting_policy_defaults_to_handle_required_for_board_and_comments_only() {
        assert_eq!(PostingPolicy::default(), PostingPolicy::HandleRequired);
        assert_eq!(
            PostingPolicyRequest::parse(&json!({"posting_policy": "handle_required"}))
                .unwrap()
                .posting_policy,
            PostingPolicy::HandleRequired
        );
        assert_eq!(
            PostingPolicyRequest::parse(&json!({"posting_policy": "allow_anonymous"}))
                .unwrap()
                .posting_policy,
            PostingPolicy::AllowAnonymous
        );
        assert!(PostingPolicyRequest::parse(&json!({"posting_policy": "open"})).is_err());
        assert!(
            PostingPolicyRequest::parse(&json!({"posting_policy": "handle_required", "extra": 1}))
                .is_err()
        );

        assert_eq!(
            decide_post_attribution(PostingPolicy::HandleRequired, ObjectKind::Board, None),
            Err(Rejection::new(
                403,
                "A handle is required to post in this community"
            ))
        );
        assert_eq!(
            decide_post_attribution(PostingPolicy::HandleRequired, ObjectKind::Comment, None),
            Err(Rejection::new(
                403,
                "A handle is required to post in this community"
            ))
        );
        assert_eq!(
            decide_post_attribution(PostingPolicy::HandleRequired, ObjectKind::Board, Some("aa")),
            Ok(())
        );
        assert_eq!(
            decide_post_attribution(
                PostingPolicy::HandleRequired,
                ObjectKind::Comment,
                Some("aa")
            ),
            Ok(())
        );
        for kind in [ObjectKind::Poll, ObjectKind::Response, ObjectKind::Mailbox] {
            assert_eq!(
                decide_post_attribution(PostingPolicy::HandleRequired, kind, None),
                Ok(())
            );
        }
        for kind in [
            ObjectKind::Board,
            ObjectKind::Comment,
            ObjectKind::Poll,
            ObjectKind::Response,
            ObjectKind::Mailbox,
        ] {
            assert_eq!(
                decide_post_attribution(PostingPolicy::AllowAnonymous, kind, None),
                Ok(())
            );
        }
    }
}
