//! Pair-scoped, applicant-first release of two prepositioned encrypted packages.
//! The coordinator commits both obligations in one local transaction. It never needs
//! either recipient's private key or either plaintext.
use crate::resume::{self, EncryptedResume, ResumePublicKey, WrappedKey};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{error::Error, io, path::Path};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub struct CoordinatorEscrow {
    connection: Connection,
    issuer: VerifyingKey,
}

pub struct Deposit<'a> {
    pub sender: &'a VerifyingKey,
    pub recipient: &'a ResumePublicKey,
    pub posted: &'a EncryptedResume,
    pub package: WrappedKey,
}

impl Deposit<'_> {
    pub fn binding(&self) -> [u8; 32] {
        resume::application_binding(self.recipient, self.sender, self.posted)
    }

    fn validate(&self) -> Result<()> {
        if self.package.commitment() != self.posted.wrapped_key_commitment {
            return Err(io::Error::other("package does not match its ciphertext").into());
        }
        Ok(())
    }
}

pub struct Authorizations {
    pub applicant_submission: Signature,
    pub company_release: Signature,
    pub issuer_identity_attestation: Signature,
}

pub fn exchange_id(resume: &[u8; 32], identity: &[u8; 32], offer: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"introducer-reciprocal-exchange-v1")
        .chain_update(resume)
        .chain_update(identity)
        .chain_update(offer)
        .finalize()
        .into()
}

pub fn acceptance_message(exchange: &[u8; 32], offer: &[u8; 32]) -> Vec<u8> {
    [
        b"introducer-applicant-accept-v2".as_slice(),
        exchange,
        offer,
    ]
    .concat()
}

pub fn company_authorization_message(exchange: &[u8; 32], offer: &[u8; 32]) -> Vec<u8> {
    [
        b"introducer-company-authorize-v1".as_slice(),
        exchange,
        offer,
    ]
    .concat()
}

/// The trusted issuer constructs and attests the company identity package.
/// Synthetic fixtures stand in for actual company/domain vetting in this demo.
pub fn identity_attestation_message(binding: &[u8; 32]) -> Vec<u8> {
    [b"introducer-company-package-v1".as_slice(), binding].concat()
}

impl CoordinatorEscrow {
    pub fn open(path: &Path, issuer: VerifyingKey) -> Result<Self> {
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=FULL;
             PRAGMA fullfsync=ON;
             CREATE TABLE IF NOT EXISTS paired_releases_v1 (
                 exchange BLOB PRIMARY KEY,
                 applicant BLOB NOT NULL,
                 offer BLOB NOT NULL,
                 resume_package BLOB NOT NULL,
                 identity_package BLOB NOT NULL,
                 company_authorization BLOB NOT NULL,
                 identity_attestation BLOB NOT NULL,
                 consent BLOB,
                 resume_available INTEGER NOT NULL DEFAULT 0
             );",
        )?;
        Ok(Self { connection, issuer })
    }

    /// Both deposits and company authorization are prerequisites, not later steps.
    /// Application submission alone is not authorization to release the resume.
    pub fn prepare(
        &mut self,
        applicant: Deposit<'_>,
        company: Deposit<'_>,
        offer: &[u8; 32],
        signatures: &Authorizations,
    ) -> Result<[u8; 32]> {
        applicant.validate()?;
        company.validate()?;
        let resume_binding = applicant.binding();
        let identity_binding = company.binding();
        let exchange = exchange_id(&resume_binding, &identity_binding, offer);
        applicant
            .sender
            .verify_strict(&resume_binding, &signatures.applicant_submission)?;
        company.sender.verify_strict(
            &company_authorization_message(&exchange, offer),
            &signatures.company_release,
        )?;
        self.issuer.verify_strict(
            &identity_attestation_message(&identity_binding),
            &signatures.issuer_identity_attestation,
        )?;
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "INSERT INTO paired_releases_v1
             (exchange, applicant, offer, resume_package, identity_package,
              company_authorization, identity_attestation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                exchange.as_slice(),
                applicant.sender.as_bytes().as_slice(),
                offer.as_slice(),
                applicant.package.to_bytes(),
                company.package.to_bytes(),
                signatures.company_release.to_bytes().as_slice(),
                signatures.issuer_identity_attestation.to_bytes().as_slice()
            ],
        )?;
        transaction.commit()?;
        Ok(exchange)
    }

    /// One durable consent record authorizes BOTH immutable prepared packages.
    pub fn commit(&mut self, exchange: &[u8; 32], consent: &Signature) -> Result<()> {
        let transaction = self.connection.transaction()?;
        let (applicant, offer): (Vec<u8>, Vec<u8>) = transaction.query_row(
            "SELECT applicant, offer FROM paired_releases_v1 WHERE exchange=?1",
            [exchange.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let applicant: [u8; 32] = applicant
            .try_into()
            .map_err(|_| io::Error::other("bad alias"))?;
        let offer: [u8; 32] = offer
            .try_into()
            .map_err(|_| io::Error::other("bad offer digest"))?;
        VerifyingKey::from_bytes(&applicant)?
            .verify_strict(&acceptance_message(exchange, &offer), consent)?;
        transaction.execute(
            "UPDATE paired_releases_v1 SET consent=?1 WHERE exchange=?2",
            params![consent.to_bytes().as_slice(), exchange.as_slice()],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Make the resume key retrievable first. Mark availability before returning;
    /// a crash after this commit can only cause an idempotent retry.
    /// The coordinator invokes this without waiting for company acknowledgment.
    pub fn release_applicant(&mut self, exchange: &[u8; 32]) -> Result<Option<WrappedKey>> {
        let transaction = self.connection.transaction()?;
        let bytes: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT resume_package FROM paired_releases_v1
             WHERE exchange=?1 AND consent IS NOT NULL",
                [exchange.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let package = bytes
            .map(|bytes| WrappedKey::from_bytes(&bytes))
            .transpose()?;
        if package.is_some() {
            transaction.execute(
                "UPDATE paired_releases_v1 SET resume_available=1 WHERE exchange=?1",
                [exchange.as_slice()],
            )?;
        }
        transaction.commit()?;
        Ok(package)
    }

    /// No company cooperation is required. Ordering concerns availability, not
    /// whether the company actually fetched or read the resume.
    pub fn release_company(&self, exchange: &[u8; 32]) -> Result<Option<WrappedKey>> {
        let bytes: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT identity_package FROM paired_releases_v1
             WHERE exchange=?1 AND consent IS NOT NULL AND resume_available=1",
                [exchange.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        bytes
            .map(|bytes| WrappedKey::from_bytes(&bytes).map_err(Into::into))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resume::ResumeKem;
    use ed25519_dalek::{Signer, SigningKey};
    use hpke::Kem;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn reciprocal_release_is_authorized_ordered_durable_and_pair_bound() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("release.sqlite");
        let mut rng = StdRng::seed_from_u64(43);
        let issuer = SigningKey::generate(&mut rng);
        let applicant = SigningKey::generate(&mut rng);
        let company = SigningKey::generate(&mut rng);
        let ap = applicant.verifying_key();
        let cp = company.verifying_key();
        let (app_secret, app_public) = ResumeKem::gen_keypair(&mut rng);
        let (comp_secret, comp_public) = ResumeKem::gen_keypair(&mut rng);
        let (resume, resume_key) = resume::encrypt(&comp_public, &ap, b"resume", &mut rng).unwrap();
        let (identity, identity_key) =
            resume::encrypt(&app_public, &cp, b"company", &mut rng).unwrap();
        let rb = resume::application_binding(&comp_public, &ap, &resume);
        let ib = resume::application_binding(&app_public, &cp, &identity);
        let offer = [7; 32];
        let exchange = exchange_id(&rb, &ib, &offer);
        let mut signatures = Authorizations {
            applicant_submission: applicant.sign(&rb),
            company_release: company.sign(&company_authorization_message(&exchange, &offer)),
            issuer_identity_attestation: issuer.sign(&identity_attestation_message(&ib)),
        };
        let mut coordinator = CoordinatorEscrow::open(&path, issuer.verifying_key()).unwrap();
        let prepare = |gate: &mut CoordinatorEscrow, offer: &[u8; 32], auth: &Authorizations| {
            gate.prepare(
                Deposit {
                    sender: &ap,
                    recipient: &comp_public,
                    posted: &resume,
                    package: resume_key.clone(),
                },
                Deposit {
                    sender: &cp,
                    recipient: &app_public,
                    posted: &identity,
                    package: identity_key.clone(),
                },
                offer,
                auth,
            )
        };
        assert!(prepare(&mut coordinator, &[8; 32], &signatures).is_err());
        signatures.issuer_identity_attestation = company.sign(&identity_attestation_message(&ib));
        assert!(prepare(&mut coordinator, &offer, &signatures).is_err());
        signatures.issuer_identity_attestation = issuer.sign(&identity_attestation_message(&ib));
        signatures.company_release =
            applicant.sign(&company_authorization_message(&exchange, &offer));
        assert!(prepare(&mut coordinator, &offer, &signatures).is_err());
        signatures.company_release =
            company.sign(&company_authorization_message(&exchange, &offer));
        assert_eq!(
            prepare(&mut coordinator, &offer, &signatures).unwrap(),
            exchange
        );
        assert!(coordinator.release_applicant(&exchange).unwrap().is_none());
        assert!(coordinator.release_company(&exchange).unwrap().is_none());
        for invalid in [
            company.sign(&acceptance_message(&exchange, &offer)),
            applicant.sign(&acceptance_message(&exchange, &[8; 32])),
            applicant.sign(&acceptance_message(&[9; 32], &offer)),
        ] {
            assert!(coordinator.commit(&exchange, &invalid).is_err());
        }
        drop(coordinator);
        let mut coordinator = CoordinatorEscrow::open(&path, issuer.verifying_key()).unwrap();
        assert!(coordinator.release_applicant(&exchange).unwrap().is_none());
        let consent = applicant.sign(&acceptance_message(&exchange, &offer));
        coordinator.commit(&exchange, &consent).unwrap();
        assert!(coordinator.release_company(&exchange).unwrap().is_none());
        drop(coordinator); // Recover commitment before the first release.
        let mut coordinator = CoordinatorEscrow::open(&path, issuer.verifying_key()).unwrap();
        let released = coordinator.release_applicant(&exchange).unwrap().unwrap();
        assert_eq!(
            resume::decrypt(&comp_secret, &ap, &resume, Some(&released)).unwrap(),
            b"resume"
        );
        drop(coordinator); // Recover between releases, with no new company message.
        let mut coordinator = CoordinatorEscrow::open(&path, issuer.verifying_key()).unwrap();
        let reciprocal = coordinator.release_company(&exchange).unwrap().unwrap();
        assert_eq!(
            resume::decrypt(&app_secret, &cp, &identity, Some(&reciprocal)).unwrap(),
            b"company"
        );
        assert!(resume::decrypt(&comp_secret, &cp, &identity, Some(&reciprocal)).is_err());
        coordinator.commit(&exchange, &consent).unwrap();
        let retried_resume = coordinator.release_applicant(&exchange).unwrap().unwrap();
        let retried_identity = coordinator.release_company(&exchange).unwrap().unwrap();
        assert_eq!(retried_resume.to_bytes(), released.to_bytes());
        assert_eq!(retried_identity.to_bytes(), reciprocal.to_bytes());
        assert!(prepare(&mut coordinator, &offer, &signatures).is_err());
        assert!(coordinator.release_company(&exchange).unwrap().is_some());
        assert!(coordinator.release_company(&[0; 32]).unwrap().is_none());
    }
}
