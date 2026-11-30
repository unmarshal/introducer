//! Fixed hiring predicates: industry membership AND industry-specific experience.
//! This is a second small circuit, not a policy language or credential framework.

use crate::{public_byte, root_message, SignedRoot};
use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::crh::sha256::constraints::Sha256Gadget;
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof};
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, cmp::CmpGadget, convert::ToBitsGadget, eq::EqGadget,
    select::CondSelectGadget, uint16::UInt16, uint8::UInt8,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const LEAF_DOMAIN: &[u8] = b"introducer-hiring-leaf-v1";
const NODE_DOMAIN: &[u8] = b"introducer-hiring-node-v1";

/// Illustrative taxonomy; these byte assignments are part of this PoC's encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Industry {
    Software = 1,
    Healthcare = 2,
    Manufacturing = 3,
}

/// Experience is in this industry, not total career experience.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attributes {
    pub industry: Industry,
    pub experience_months: u16,
}

/// Public query; both predicates must hold. Duplicate industries mean a singleton.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HiringPolicy {
    pub allowed_industries: [Industry; 2],
    pub minimum_experience_months: u16,
}

impl HiringPolicy {
    /// Canonical query binding for the applicant's release authorization.
    pub fn digest(self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"introducer-hiring-query-v1")
            .chain_update(self.bytes())
            .finalize()
            .into()
    }

    pub fn matches(&self, attributes: Attributes) -> bool {
        self.allowed_industries.contains(&attributes.industry)
            && attributes.experience_months >= self.minimum_experience_months
    }

    fn bytes(self) -> [u8; 4] {
        let months = self.minimum_experience_months.to_le_bytes();
        [
            self.allowed_industries[0] as u8,
            self.allowed_industries[1] as u8,
            months[0],
            months[1],
        ]
    }
}

#[derive(Clone)]
pub struct Record {
    pub attributes: Attributes,
    /// Hash binding the application alias, recipient and encrypted resume.
    pub application_binding: [u8; 32],
}

#[derive(Clone)]
pub struct HiringWitness {
    pub record: Record,
    pub salt: [u8; 32],
    pub sibling: [u8; 32],
    pub is_right: bool,
}

#[derive(Clone)]
pub struct HiringCircuit {
    pub root: [u8; 32],
    pub policy: HiringPolicy,
    pub application_binding: [u8; 32],
    pub witness: HiringWitness,
}

fn leaf(record: &Record, salt: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(LEAF_DOMAIN)
        .chain_update([record.attributes.industry as u8])
        .chain_update(record.attributes.experience_months.to_le_bytes())
        .chain_update(record.application_binding)
        .chain_update(salt)
        .finalize()
        .into()
}

/// Synthetic issuance, standing in for issuer verification of the input attributes.
pub fn issue_batch(
    records: [Record; 2],
    issuer: &SigningKey,
    rng: &mut (impl RngCore + CryptoRng),
) -> (SignedRoot, [HiringWitness; 2]) {
    let mut salts = [[0u8; 32]; 2];
    for salt in &mut salts {
        rng.fill_bytes(salt);
    }
    let leaves = [leaf(&records[0], &salts[0]), leaf(&records[1], &salts[1])];
    let root: [u8; 32] = Sha256::new()
        .chain_update(NODE_DOMAIN)
        .chain_update(leaves[0])
        .chain_update(leaves[1])
        .finalize()
        .into();
    let signed = SignedRoot {
        root,
        signature: issuer.sign(&root_message(&root)),
    };
    let witnesses = std::array::from_fn(|i| HiringWitness {
        record: records[i].clone(),
        salt: salts[i],
        sibling: leaves[1 - i],
        is_right: i == 1,
    });
    (signed, witnesses)
}

fn input_bytes(root: &[u8; 32], policy: HiringPolicy, binding: &[u8; 32]) -> Vec<u8> {
    [root.as_slice(), binding.as_slice(), &policy.bytes()].concat()
}

fn public_inputs(root: &[u8; 32], policy: HiringPolicy, binding: &[u8; 32]) -> Vec<Fr> {
    input_bytes(root, policy, binding)
        .into_iter()
        .flat_map(|byte| (0..8).map(move |bit| Fr::from(u64::from((byte >> bit) & 1))))
        .collect()
}

impl ConstraintSynthesizer<Fr> for HiringCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let public = input_bytes(&self.root, self.policy, &self.application_binding)
            .into_iter()
            .map(|byte| public_byte(cs.clone(), byte))
            .collect::<Result<Vec<_>, _>>()?;
        let root = &public[..32];
        let binding = &public[32..64];
        let allowed = &public[64..66];
        let minimum = UInt16::from_bits_le(
            &public[66..68]
                .iter()
                .map(ToBitsGadget::to_bits_le)
                .collect::<Result<Vec<_>, _>>()?
                .concat(),
        );
        let attrs = self.witness.record.attributes;
        let industry = UInt8::new_witness(cs.clone(), || Ok(attrs.industry as u8))?;
        let months = UInt16::new_witness(cs.clone(), || Ok(attrs.experience_months))?;
        let salt = UInt8::new_witness_vec(cs.clone(), &self.witness.salt)?;
        let record_binding =
            UInt8::new_witness_vec(cs.clone(), &self.witness.record.application_binding)?;
        record_binding.as_slice().enforce_equal(binding)?;
        let sibling = UInt8::new_witness_vec(cs.clone(), &self.witness.sibling)?;
        let is_right = Boolean::new_witness(cs, || Ok(self.witness.is_right))?;

        let mut payload = UInt8::constant_vec(LEAF_DOMAIN);
        payload.push(industry.clone());
        for bits in months.to_bits_le()?.chunks(8) {
            payload.push(UInt8::from_bits_le(bits));
        }
        payload.extend(record_binding);
        payload.extend(salt);
        let own = Sha256Gadget::digest(&payload)?.0;
        let mut node = UInt8::constant_vec(NODE_DOMAIN);
        for (a, b) in own.iter().zip(&sibling) {
            node.push(UInt8::conditionally_select(&is_right, b, a)?);
        }
        for (a, b) in own.iter().zip(&sibling) {
            node.push(UInt8::conditionally_select(&is_right, a, b)?);
        }
        Sha256Gadget::digest(&node)?
            .0
            .as_slice()
            .enforce_equal(root)?;
        Boolean::kary_or(&[industry.is_eq(&allowed[0])?, industry.is_eq(&allowed[1])?])?
            .enforce_equal(&Boolean::TRUE)?;
        months.is_ge(&minimum)?.enforce_equal(&Boolean::TRUE)
    }
}

pub fn verify(
    circuit_key: &PreparedVerifyingKey<Bls12_381>,
    issuer: &VerifyingKey,
    signed: &SignedRoot,
    policy: HiringPolicy,
    expected_binding: &[u8; 32],
    proof: &Proof<Bls12_381>,
) -> Result<bool, SynthesisError> {
    if issuer
        .verify_strict(&root_message(&signed.root), &signed.signature)
        .is_err()
    {
        return Ok(false);
    }
    Groth16::<Bls12_381>::verify_proof(
        circuit_key,
        proof,
        &public_inputs(&signed.root, policy, expected_binding),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_groth16::prepare_verifying_key;
    use ark_relations::r1cs::ConstraintSystem;
    use rand::{rngs::StdRng, SeedableRng};

    fn fixture(months: u16) -> (SignedRoot, HiringCircuit, SigningKey) {
        let mut rng = StdRng::seed_from_u64(40);
        let issuer = SigningKey::generate(&mut rng);
        let record = Record {
            attributes: Attributes {
                industry: Industry::Software,
                experience_months: months,
            },
            application_binding: [1; 32],
        };
        let (signed, witnesses) = issue_batch([record.clone(), record], &issuer, &mut rng);
        let circuit = HiringCircuit {
            root: signed.root,
            policy: HiringPolicy {
                allowed_industries: [Industry::Software, Industry::Healthcare],
                minimum_experience_months: months,
            },
            application_binding: [1; 32],
            witness: witnesses[0].clone(),
        };
        (signed, circuit, issuer)
    }

    fn satisfied(circuit: HiringCircuit) -> bool {
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn numeric_boundaries_conjunction_and_binding() {
        for months in [0, 36, u16::MAX] {
            let (_, circuit, _) = fixture(months);
            assert!(satisfied(circuit.clone()));
            if months < u16::MAX {
                let mut too_high = circuit.clone();
                too_high.policy.minimum_experience_months += 1;
                assert!(!satisfied(too_high));
            }
            if months > 0 {
                let mut lower = circuit;
                lower.policy.minimum_experience_months -= 1;
                assert!(satisfied(lower));
            }
        }
        let (_, circuit, _) = fixture(36);
        let mut excluded = circuit.clone();
        excluded.policy.allowed_industries = [Industry::Manufacturing; 2];
        assert!(!satisfied(excluded));
        let mut inflated = circuit.clone();
        inflated.witness.record.attributes.experience_months = 120;
        assert!(!satisfied(inflated));
        let mut substituted = circuit.clone();
        substituted.application_binding[0] ^= 1;
        assert!(!satisfied(substituted));
        // Changing both witness and public binding still breaks certified membership.
        let mut forged = circuit;
        forged.application_binding[0] ^= 1;
        forged.witness.record.application_binding = forged.application_binding;
        assert!(!satisfied(forged));
    }

    #[test]
    fn real_proof_rejects_changed_policy_binding_and_issuer() {
        let mut rng = StdRng::seed_from_u64(41);
        let (signed, circuit, issuer) = fixture(36);
        let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(
            circuit.clone(),
            &mut rng,
        )
        .unwrap();
        let vk = prepare_verifying_key(&pk.vk);
        let proof = Groth16::<Bls12_381>::create_random_proof_with_reduction(
            circuit.clone(),
            &pk,
            &mut rng,
        )
        .unwrap();
        let check = |key: &VerifyingKey, policy: HiringPolicy, binding: &[u8; 32]| {
            verify(&vk, key, &signed, policy, binding, &proof).unwrap()
        };
        assert!(check(&issuer.verifying_key(), circuit.policy, &[1; 32]));
        // Even a looser query must require a new proof: the query is public input.
        let mut changed = circuit.policy;
        changed.minimum_experience_months = 0;
        assert!(!check(&issuer.verifying_key(), changed, &[1; 32]));
        assert!(!check(&issuer.verifying_key(), circuit.policy, &[2; 32]));
        let other = SigningKey::generate(&mut rng);
        assert!(!check(&other.verifying_key(), circuit.policy, &[1; 32]));
    }
}
