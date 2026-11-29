use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::{prepare_verifying_key, Groth16};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::CanonicalSerialize;
use arkworks_predicates_poc::{issue_batch, verify, PredicateCircuit};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::{error::Error, time::Instant};

fn main() -> Result<(), Box<dyn Error>> {
    let mut rng = OsRng;
    let issuer = SigningKey::generate(&mut rng);
    let (signed, witnesses) = issue_batch([3, 7], &issuer, &mut rng);
    let circuit = PredicateCircuit {
        root: signed.root,
        allowed: [3, 7],
        witness: witnesses[0].clone(),
    };
    let cs = ConstraintSystem::<Fr>::new_ref();
    circuit.clone().generate_constraints(cs.clone())?;
    assert!(cs.is_satisfied()?);
    println!("Constraints: {}", cs.num_constraints());
    println!("Public field inputs: {}", cs.num_instance_variables() - 1);
    drop(cs);

    let start = Instant::now();
    let pk =
        Groth16::<Bls12_381>::generate_random_parameters_with_reduction(circuit.clone(), &mut rng)?;
    println!("Local demo setup: {:?}", start.elapsed());
    let vk = prepare_verifying_key(&pk.vk);

    let start = Instant::now();
    let proof = Groth16::<Bls12_381>::create_random_proof_with_reduction(circuit, &pk, &mut rng)?;
    println!("Proving: {:?}", start.elapsed());
    println!("Compressed proof bytes: {}", proof.compressed_size());

    let start = Instant::now();
    let accepted = verify(&vk, &issuer.verifying_key(), &signed, [3, 7], &proof)?;
    println!("Verification: {:?}; accepted: {accepted}", start.elapsed());
    assert!(accepted);
    assert!(!verify(
        &vk,
        &issuer.verifying_key(),
        &signed,
        [1, 2],
        &proof
    )?);
    println!("Changed predicate rejected.");
    Ok(())
}
