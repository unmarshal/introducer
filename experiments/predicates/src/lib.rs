//! Minimal predicate experiment, not a production credential protocol.
//!
//! The issuer signs a shared two-leaf SHA-256 root. Groth16 proves a private
//! salted record belongs to that root and its category is in a public set.
//! Root authentication happens outside the circuit, bound through public inputs.

pub mod escrow;
pub mod hiring;
pub mod opportunity;
pub mod resume;

use ark_bls12_381::{Bls12_381, Fr};
use ark_crypto_primitives::crh::sha256::constraints::Sha256Gadget;
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof};
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, eq::EqGadget, select::CondSelectGadget, uint8::UInt8,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

const LEAF_DOMAIN: &[u8] = b"introducer-poc-leaf-v1";
const NODE_DOMAIN: &[u8] = b"introducer-poc-node-v1";
const SIGN_DOMAIN: &[u8] = b"introducer-poc-root-v1";

#[derive(Clone)]
pub struct Witness {
    pub category: u8,
    pub salt: [u8; 32],
    pub sibling: [u8; 32],
    pub is_right: bool,
}

#[derive(Clone)]
pub struct SignedRoot {
    pub root: [u8; 32],
    pub signature: Signature,
}

#[derive(Clone)]
pub struct PredicateCircuit {
    pub root: [u8; 32],
    pub allowed: [u8; 2],
    pub witness: Witness,
}

fn leaf(category: u8, salt: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(LEAF_DOMAIN)
        .chain_update([category])
        .chain_update(salt)
        .finalize()
        .into()
}

fn root_message(root: &[u8; 32]) -> Vec<u8> {
    [SIGN_DOMAIN, root.as_slice()].concat()
}

/// Demo issuance for two records; no persistence, real identities or revocation.
pub fn issue_batch(
    categories: [u8; 2],
    issuer: &SigningKey,
    rng: &mut (impl RngCore + CryptoRng),
) -> (SignedRoot, [Witness; 2]) {
    let mut salts = [[0u8; 32]; 2];
    for salt in &mut salts {
        rng.fill_bytes(salt);
    }
    let leaves = [
        leaf(categories[0], &salts[0]),
        leaf(categories[1], &salts[1]),
    ];
    let root: [u8; 32] = Sha256::new()
        .chain_update(NODE_DOMAIN)
        .chain_update(leaves[0])
        .chain_update(leaves[1])
        .finalize()
        .into();
    let signed = SignedRoot {
        signature: issuer.sign(&root_message(&root)),
        root,
    };
    let witnesses = std::array::from_fn(|i| Witness {
        category: categories[i],
        salt: salts[i],
        sibling: leaves[1 - i],
        is_right: i == 1,
    });
    (signed, witnesses)
}

// Explicit bit allocation keeps the verifier's input encoding unambiguous.
fn public_byte(cs: ConstraintSystemRef<Fr>, value: u8) -> Result<UInt8<Fr>, SynthesisError> {
    let bits = (0..8)
        .map(|bit| Boolean::new_input(cs.clone(), || Ok((value >> bit) & 1 == 1)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(UInt8::from_bits_le(&bits))
}

pub fn public_inputs(root: &[u8; 32], allowed: &[u8; 2]) -> Vec<Fr> {
    root.iter()
        .chain(allowed)
        .flat_map(|byte| (0..8).map(move |bit| Fr::from(u64::from((byte >> bit) & 1))))
        .collect()
}

impl ConstraintSynthesizer<Fr> for PredicateCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let root = self
            .root
            .iter()
            .map(|byte| public_byte(cs.clone(), *byte))
            .collect::<Result<Vec<_>, _>>()?;
        let allowed = self
            .allowed
            .iter()
            .map(|byte| public_byte(cs.clone(), *byte))
            .collect::<Result<Vec<_>, _>>()?;
        let category = UInt8::new_witness(cs.clone(), || Ok(self.witness.category))?;
        let salt = UInt8::new_witness_vec(cs.clone(), &self.witness.salt)?;
        let sibling = UInt8::new_witness_vec(cs.clone(), &self.witness.sibling)?;
        let is_right = Boolean::new_witness(cs, || Ok(self.witness.is_right))?;

        let mut leaf_input = UInt8::constant_vec(LEAF_DOMAIN);
        leaf_input.push(category.clone());
        leaf_input.extend(salt);
        let digest = Sha256Gadget::digest(&leaf_input)?;

        let mut node_input = UInt8::constant_vec(NODE_DOMAIN);
        for (own, other) in digest.0.iter().zip(&sibling) {
            node_input.push(UInt8::conditionally_select(&is_right, other, own)?);
        }
        for (own, other) in digest.0.iter().zip(&sibling) {
            node_input.push(UInt8::conditionally_select(&is_right, own, other)?);
        }
        Sha256Gadget::digest(&node_input)?.0.enforce_equal(&root)?;

        Boolean::kary_or(&[category.is_eq(&allowed[0])?, category.is_eq(&allowed[1])?])?
            .enforce_equal(&Boolean::TRUE)
    }
}

/// Both the expected issuer and circuit verifying key are verifier-controlled.
/// Checking a Groth16 proof without authenticating its root is insufficient.
pub fn verify(
    circuit_key: &PreparedVerifyingKey<Bls12_381>,
    issuer: &VerifyingKey,
    signed: &SignedRoot,
    allowed: [u8; 2],
    proof: &Proof<Bls12_381>,
) -> Result<bool, SynthesisError> {
    if issuer
        .verify_strict(&root_message(&signed.root), &signed.signature)
        .is_err()
    {
        return Ok(false);
    }
    Groth16::<Bls12_381>::verify_proof(circuit_key, proof, &public_inputs(&signed.root, &allowed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_groth16::prepare_verifying_key;
    use ark_relations::r1cs::ConstraintSystem;
    use rand::{rngs::StdRng, SeedableRng};

    fn satisfied(circuit: PredicateCircuit) -> bool {
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn predicates_and_membership_are_both_constrained() {
        let mut rng = StdRng::seed_from_u64(1);
        let issuer = SigningKey::generate(&mut rng);
        let (signed, witnesses) = issue_batch([3, 7], &issuer, &mut rng);
        let circuit = PredicateCircuit {
            root: signed.root,
            allowed: [3, 7],
            witness: witnesses[0].clone(),
        };
        assert!(satisfied(circuit.clone()));
        assert!(satisfied(PredicateCircuit {
            witness: witnesses[1].clone(),
            ..circuit.clone()
        }));

        // A real credential whose category fails the requested predicate.
        let mut bad = circuit.clone();
        bad.allowed = [1, 2];
        assert!(!satisfied(bad));

        // A different allowed category must not work with the original credential.
        let mut bad = circuit.clone();
        bad.witness.category = 7;
        assert!(!satisfied(bad));

        let mut bad = circuit.clone();
        bad.witness.salt[0] ^= 1;
        assert!(!satisfied(bad));

        let mut bad = circuit.clone();
        bad.witness.sibling[0] ^= 1;
        assert!(!satisfied(bad));

        let mut bad = circuit;
        bad.witness.is_right = true;
        assert!(!satisfied(bad));
    }

    #[test]
    fn proof_is_bound_to_authenticated_root_and_requested_predicate() {
        let mut rng = StdRng::seed_from_u64(2);
        let issuer = SigningKey::generate(&mut rng);
        let (signed, witnesses) = issue_batch([3, 7], &issuer, &mut rng);
        let circuit = PredicateCircuit {
            root: signed.root,
            allowed: [3, 7],
            witness: witnesses[0].clone(),
        };
        // Test setup only: parameters are generated locally for this circuit.
        let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(
            circuit.clone(),
            &mut rng,
        )
        .unwrap();
        let vk = prepare_verifying_key(&pk.vk);
        let proof =
            Groth16::<Bls12_381>::create_random_proof_with_reduction(circuit, &pk, &mut rng)
                .unwrap();
        assert!(verify(&vk, &issuer.verifying_key(), &signed, [3, 7], &proof).unwrap());
        assert!(!verify(&vk, &issuer.verifying_key(), &signed, [1, 2], &proof).unwrap());

        let other_issuer = SigningKey::generate(&mut rng);
        assert!(!verify(&vk, &other_issuer.verifying_key(), &signed, [3, 7], &proof).unwrap());

        // Even a different legitimately signed root cannot be substituted.
        let (other_root, _) = issue_batch([3, 7], &issuer, &mut rng);
        assert!(!verify(&vk, &issuer.verifying_key(), &other_root, [3, 7], &proof).unwrap());

        // An attacker cannot certify the otherwise valid root with its own key.
        let forged = SignedRoot {
            root: signed.root,
            signature: other_issuer.sign(&root_message(&signed.root)),
        };
        assert!(!verify(&vk, &issuer.verifying_key(), &forged, [3, 7], &proof).unwrap());
    }
}
