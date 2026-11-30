use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::{prepare_verifying_key, Groth16};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::CanonicalSerialize;
use arkworks_predicates_poc::{
    escrow::{
        acceptance_message, company_authorization_message, exchange_id,
        identity_attestation_message, Authorizations, CoordinatorEscrow, Deposit,
    },
    hiring::{self, Attributes, HiringCircuit, HiringPolicy, Industry, Record},
    opportunity::{CompanyIdentity, Position},
    resume::{self, ResumeKem},
};
use ed25519_dalek::{Signer, SigningKey};
use hpke::Kem;
use rand::{rngs::OsRng, RngCore};
use std::{env, error::Error, fs, io, time::Instant};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    if !(args.len() == 5 || (args.len() == 6 && args[5] == "--decline")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: hiring_demo ATTRIBUTES POLICY RESUME POSITION COMPANY [--decline]",
        )
        .into());
    }
    let attributes: Attributes = serde_json::from_slice(&fs::read(&args[0])?)?;
    let policy: HiringPolicy = serde_json::from_slice(&fs::read(&args[1])?)?;
    let plaintext_resume = fs::read(&args[2])?;
    let position: Position = serde_json::from_slice(&fs::read(&args[3])?)?;
    position.validate().map_err(io::Error::other)?;
    let company_identity: CompanyIdentity = serde_json::from_slice(&fs::read(&args[4])?)?;
    let offer = position.offer_digest(policy)?;
    let decline = args.len() == 6;
    let mut rng = OsRng;
    fs::create_dir_all("runs")?;
    let directory = tempfile::Builder::new()
        .prefix("consent-demo-")
        .tempdir_in("runs")?;
    let escrow_path = directory.path().join("release.sqlite");

    println!("1. Generate issuer, applicant/company alias and recipient encryption keypairs.");
    let issuer = SigningKey::generate(&mut rng);
    let applicant = SigningKey::generate(&mut rng);
    let company = SigningKey::generate(&mut rng);
    let applicant_alias = applicant.verifying_key();
    let company_alias = company.verifying_key();
    let (applicant_secret, applicant_recipient) = ResumeKem::gen_keypair(&mut rng);
    let (company_secret, company_recipient) = ResumeKem::gen_keypair(&mut rng);
    let mut company_secret = Some(company_secret);
    let mut escrow = CoordinatorEscrow::open(&escrow_path, issuer.verifying_key())?;

    println!("2. Load attributes and company identity at the simulated issuer.");
    println!("   Synthetic fixtures replace real vetting and domain verification.");
    let (encrypted_resume, resume_key) = resume::encrypt(
        &company_recipient,
        &applicant_alias,
        &plaintext_resume,
        &mut rng,
    )?;
    // The trusted issuer constructs and attests this identity package transiently.
    // Only ciphertext and its wrapped key are retained for the exchange.
    let (encrypted_identity, identity_key) = resume::encrypt(
        &applicant_recipient,
        &company_alias,
        &serde_json::to_vec(&company_identity)?,
        &mut rng,
    )?;
    drop(company_identity);
    let resume_binding =
        resume::application_binding(&company_recipient, &applicant_alias, &encrypted_resume);
    let identity_binding =
        resume::application_binding(&applicant_recipient, &company_alias, &encrypted_identity);
    let exchange = exchange_id(&resume_binding, &identity_binding, &offer);
    let authorizations = Authorizations {
        applicant_submission: applicant.sign(&resume_binding),
        company_release: company.sign(&company_authorization_message(&exchange, &offer)),
        issuer_identity_attestation: issuer.sign(&identity_attestation_message(&identity_binding)),
    };
    escrow.prepare(
        Deposit {
            sender: &applicant_alias,
            recipient: &company_recipient,
            posted: &encrypted_resume,
            package: resume_key,
        },
        Deposit {
            sender: &company_alias,
            recipient: &applicant_recipient,
            posted: &encrypted_identity,
            package: identity_key,
        },
        &offer,
        &authorizations,
    )?;
    println!(
        "3. Preposition encrypted resume and company identity with their intended recipients."
    );
    println!(
        "   Coordinator stores both wrapped keys; company preauthorizes reciprocal disclosure."
    );
    let premature_resume = escrow.release_applicant(&exchange)?;
    let premature_identity = escrow.release_company(&exchange)?;
    assert!(premature_resume.is_none() && premature_identity.is_none());
    assert!(resume::decrypt(
        company_secret.as_ref().expect("company is connected"),
        &applicant_alias,
        &encrypted_resume,
        premature_resume.as_ref(),
    )
    .is_err());
    assert!(resume::decrypt(
        &applicant_secret,
        &company_alias,
        &encrypted_identity,
        premature_identity.as_ref(),
    )
    .is_err());
    println!(
        "   Before acceptance: company cannot decrypt resume; applicant cannot decrypt identity."
    );

    let mut other_binding = [0u8; 32];
    rng.fill_bytes(&mut other_binding);
    let (signed, witnesses) = hiring::issue_batch(
        [
            Record {
                attributes,
                application_binding: resume_binding,
            },
            Record {
                attributes: Attributes {
                    industry: Industry::Manufacturing,
                    experience_months: 12,
                },
                application_binding: other_binding,
            },
        ],
        &issuer,
        &mut rng,
    );
    println!("4. Applicant receives an issuer credential and reviews this anonymous position:");
    println!("{}", serde_json::to_string_pretty(&position)?);
    println!("   Company query: {}", serde_json::to_string(&policy)?);
    if !policy.matches(attributes) {
        println!("   No match: no proof, no consent, neither identity is released.");
        return Ok(());
    }
    let circuit = HiringCircuit {
        root: signed.root,
        policy,
        application_binding: resume_binding,
        witness: witnesses[0].clone(),
    };
    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit.clone().generate_constraints(cs.clone())?;
    if !cs.is_satisfied()? {
        return Err(io::Error::other("native policy and circuit disagree").into());
    }
    println!("   Circuit constraints: {}", cs.num_constraints());
    drop(cs);
    let start = Instant::now();
    let pk =
        Groth16::<Bls12_381>::generate_random_parameters_with_reduction(circuit.clone(), &mut rng)?;
    println!("   Local demo setup: {:?}", start.elapsed());
    let vk = prepare_verifying_key(&pk.vk);
    let start = Instant::now();
    let proof = Groth16::<Bls12_381>::create_random_proof_with_reduction(circuit, &pk, &mut rng)?;
    println!(
        "5. Applicant proves predicates: {:?}, {} bytes.",
        start.elapsed(),
        proof.compressed_size()
    );
    let received_binding =
        resume::application_binding(&company_recipient, &applicant_alias, &encrypted_resume);
    applicant_alias.verify_strict(&received_binding, &authorizations.applicant_submission)?;
    if !hiring::verify(
        &vk,
        &issuer.verifying_key(),
        &signed,
        policy,
        &received_binding,
        &proof,
    )? {
        return Err(io::Error::other("credential/predicate verification failed").into());
    }
    println!("6. Company verifies the proof. A match still does not authorize disclosure.");
    assert!(escrow.release_applicant(&exchange)?.is_none());
    assert!(escrow.release_company(&exchange)?.is_none());
    if decline {
        println!("7. Applicant declines. Both keys remain withheld despite the valid proof.");
        return Ok(());
    }
    // Acceptance covers both exact ciphertexts and the reviewed position/query.
    let reviewed_offer = position.offer_digest(policy)?;
    company_alias.verify_strict(
        &company_authorization_message(&exchange, &reviewed_offer),
        &authorizations.company_release,
    )?;
    issuer.verifying_key().verify_strict(
        &identity_attestation_message(&identity_binding),
        &authorizations.issuer_identity_attestation,
    )?;
    let consent = applicant.sign(&acceptance_message(&exchange, &reviewed_offer));
    escrow.commit(&exchange, &consent)?;
    println!("7. Applicant accepts; coordinator atomically commits BOTH releases.");
    assert!(escrow.release_company(&exchange)?.is_none());
    drop(escrow);
    let mut escrow = CoordinatorEscrow::open(&escrow_path, issuer.verifying_key())?;
    let resume_key = escrow
        .release_applicant(&exchange)?
        .ok_or_else(|| io::Error::other("missing resume release"))?;
    let opened = resume::decrypt(
        &company_secret.take().expect("company is connected"),
        &applicant_alias,
        &encrypted_resume,
        Some(&resume_key),
    )?;
    assert_eq!(opened, plaintext_resume);
    println!(
        "8. Applicant-first: company can decrypt the resume:\n{}",
        String::from_utf8(opened)?
    );

    // No company secret, signature or acknowledgment is needed after this point.
    assert!(company_secret.is_none());
    drop(company);
    drop(escrow);
    println!("9. Company disconnects; coordinator restarts between releases.");
    let escrow = CoordinatorEscrow::open(&escrow_path, issuer.verifying_key())?;
    let identity_key = escrow
        .release_company(&exchange)?
        .ok_or_else(|| io::Error::other("missing reciprocal release"))?;
    let opened = resume::decrypt(
        &applicant_secret,
        &company_alias,
        &encrypted_identity,
        Some(&identity_key),
    )?;
    let revealed: CompanyIdentity = serde_json::from_slice(&opened)?;
    println!(
        "10. Applicant decrypts the issuer-attested company identity:\n{}",
        serde_json::to_string_pretty(&revealed)?
    );
    println!(
        "No further company approval was required. Private resume-key correctness remains assumed."
    );
    Ok(())
}
