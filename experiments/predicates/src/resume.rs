//! Resume envelope encryption. The board gets EncryptedResume; the coordinator keeps
//! WrappedKey until consent. Neither the board nor coordinator receives the plaintext key.
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305 as ResumeCipher, KeyInit,
};
use ed25519_dalek::VerifyingKey;
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, HpkeError, Kem,
    OpModeR, OpModeS, Serializable,
};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use std::{error::Error, fmt};

pub type ResumeKem = X25519HkdfSha256;
pub type ResumePublicKey = <ResumeKem as Kem>::PublicKey;
pub type ResumePrivateKey = <ResumeKem as Kem>::PrivateKey;
const INFO: &[u8] = b"introducer-demo-key-release-v1";

#[derive(Clone)]
pub struct EncryptedResume {
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub wrapped_key_commitment: [u8; 32],
}

#[derive(Clone)]
pub struct WrappedKey {
    encapsulated_key: <ResumeKem as Kem>::EncappedKey,
    ciphertext: Vec<u8>,
}

#[derive(Debug)]
pub enum ResumeError {
    KeyWithheld,
    PackageMismatch,
    Authentication,
    InvalidPackage,
    Hpke(HpkeError),
}

impl fmt::Display for ResumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyWithheld => write!(f, "coordinator has not released the wrapped resume key"),
            Self::PackageMismatch => write!(f, "wrapped key does not match this application"),
            Self::Authentication => write!(f, "resume authentication failed"),
            Self::InvalidPackage => write!(f, "invalid wrapped key"),
            Self::Hpke(error) => write!(f, "{error}"),
        }
    }
}

impl Error for ResumeError {}
impl From<HpkeError> for ResumeError {
    fn from(error: HpkeError) -> Self {
        Self::Hpke(error)
    }
}

impl WrappedKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.encapsulated_key.to_bytes().as_slice(),
            &self.ciphertext,
        ]
        .concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ResumeError> {
        // X25519 encapsulated key (32) + encrypted 32-byte key + AEAD tag (16).
        if bytes.len() != 80 {
            return Err(ResumeError::InvalidPackage);
        }
        Ok(Self {
            encapsulated_key: <ResumeKem as Kem>::EncappedKey::from_bytes(&bytes[..32])?,
            ciphertext: bytes[32..].to_vec(),
        })
    }

    pub fn commitment(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"introducer-wrapped-key-v1")
            .chain_update(self.to_bytes())
            .finalize()
            .into()
    }
}

fn context(
    recipient: &ResumePublicKey,
    applicant: &VerifyingKey,
    encrypted: &EncryptedResume,
) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"introducer-resume-context-v2")
        .chain_update(applicant.as_bytes())
        .chain_update(recipient.to_bytes())
        .chain_update(encrypted.nonce)
        .chain_update(&encrypted.ciphertext)
        .finalize()
        .into()
}

pub fn encrypt(
    recipient: &ResumePublicKey,
    applicant: &VerifyingKey,
    plaintext: &[u8],
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<(EncryptedResume, WrappedKey), ResumeError> {
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut key);
    rng.fill_bytes(&mut nonce);
    let ciphertext = ResumeCipher::new((&key).into())
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: applicant.as_bytes(),
            },
        )
        .map_err(|_| ResumeError::Authentication)?;
    let mut posted = EncryptedResume {
        nonce,
        ciphertext,
        wrapped_key_commitment: [0; 32],
    };
    let aad = context(recipient, applicant, &posted);
    let (encapsulated_key, mut sender) = hpke::setup_sender::<
        ChaCha20Poly1305,
        HkdfSha256,
        ResumeKem,
        _,
    >(&OpModeS::Base, recipient, INFO, rng)?;
    let package = WrappedKey {
        encapsulated_key,
        ciphertext: sender.seal(&key, &aad)?,
    };
    posted.wrapped_key_commitment = package.commitment();
    Ok((posted, package))
}

pub fn decrypt(
    recipient: &ResumePrivateKey,
    applicant: &VerifyingKey,
    encrypted: &EncryptedResume,
    released_key: Option<&WrappedKey>,
) -> Result<Vec<u8>, ResumeError> {
    let package = released_key.ok_or(ResumeError::KeyWithheld)?;
    if package.commitment() != encrypted.wrapped_key_commitment {
        return Err(ResumeError::PackageMismatch);
    }
    let aad = context(&ResumeKem::sk_to_pk(recipient), applicant, encrypted);
    let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, ResumeKem>(
        &OpModeR::Base,
        recipient,
        &package.encapsulated_key,
        INFO,
    )?;
    let key = receiver.open(&package.ciphertext, &aad)?;
    let cipher = ResumeCipher::new_from_slice(&key).map_err(|_| ResumeError::InvalidPackage)?;
    cipher
        .decrypt(
            (&encrypted.nonce).into(),
            Payload {
                msg: &encrypted.ciphertext,
                aad: applicant.as_bytes(),
            },
        )
        .map_err(|_| ResumeError::Authentication)
}

/// Commits to the full encrypted application, including the withheld package.
pub fn application_binding(
    recipient: &ResumePublicKey,
    applicant: &VerifyingKey,
    encrypted: &EncryptedResume,
) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"introducer-demo-application-v2")
        .chain_update(context(recipient, applicant, encrypted))
        .chain_update(encrypted.wrapped_key_commitment)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn key_is_required_and_packages_cannot_be_swapped() {
        let mut rng = StdRng::seed_from_u64(42);
        let applicant = SigningKey::generate(&mut rng).verifying_key();
        let other_applicant = SigningKey::generate(&mut rng).verifying_key();
        let (secret, public) = ResumeKem::gen_keypair(&mut rng);
        let (wrong_secret, _) = ResumeKem::gen_keypair(&mut rng);
        let (mut encrypted, package) = encrypt(&public, &applicant, b"resume", &mut rng).unwrap();
        assert!(matches!(
            decrypt(&secret, &applicant, &encrypted, None),
            Err(ResumeError::KeyWithheld)
        ));
        assert_eq!(
            decrypt(&secret, &applicant, &encrypted, Some(&package)).unwrap(),
            b"resume"
        );
        assert!(decrypt(&wrong_secret, &applicant, &encrypted, Some(&package)).is_err());
        assert!(decrypt(&secret, &other_applicant, &encrypted, Some(&package)).is_err());
        let (_, other_package) = encrypt(&public, &applicant, b"other", &mut rng).unwrap();
        assert!(decrypt(&secret, &applicant, &encrypted, Some(&other_package)).is_err());
        let binding = application_binding(&public, &applicant, &encrypted);
        encrypted.ciphertext[0] ^= 1;
        assert_ne!(
            binding,
            application_binding(&public, &applicant, &encrypted)
        );
        assert!(decrypt(&secret, &applicant, &encrypted, Some(&package)).is_err());
    }
}
