use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use light_poseidon::{Poseidon, PoseidonHasher};
use serde_json::Value;
use std::{fs, str::FromStr};

const MODULUS: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

fn canonical(s: &str, nonzero: bool) -> Result<Fr, String> {
    if s.is_empty()
        || !s.bytes().all(|c| c.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
        || (nonzero && s == "0")
        || s.len() > MODULUS.len()
        || (s.len() == MODULUS.len() && s >= MODULUS)
    {
        return Err(format!("noncanonical field value: {s}"));
    }
    Fr::from_str(s).map_err(|_| "invalid field value".into())
}
fn field(v: &Value) -> Fr {
    canonical(v.as_str().unwrap(), false).unwrap()
}
fn text(v: Fr) -> String {
    v.into_bigint().to_string()
}
fn hash(a: Fr, b: Fr) -> Fr {
    Poseidon::<Fr>::new_circom(2)
        .unwrap()
        .hash(&[a, b])
        .unwrap()
}
fn layers(leaves: &[Fr]) -> Vec<Vec<Fr>> {
    let mut result = vec![leaves.to_vec()];
    while result.last().unwrap().len() > 1 {
        let next = result
            .last()
            .unwrap()
            .chunks(2)
            .map(|pair| {
                if pair.len() == 2 {
                    hash(pair[0], pair[1])
                } else {
                    pair[0]
                }
            })
            .collect();
        result.push(next);
    }
    result
}
fn root(leaves: &[Fr]) -> Fr {
    layers(leaves)
        .last()
        .unwrap()
        .first()
        .copied()
        .unwrap_or(Fr::from(0u64))
}
// Append-only frontier: completed left subtrees are retained at each height.
// Fold low to high to promote an unpaired subtree without zero padding.
#[derive(Default)]
struct Incremental {
    frontier: Vec<Option<Fr>>,
}
impl Incremental {
    fn insert(&mut self, mut node: Fr) {
        let mut height = 0;
        loop {
            if height == self.frontier.len() {
                self.frontier.push(None);
            }
            match self.frontier[height].take() {
                Some(left) => {
                    node = hash(left, node);
                    height += 1;
                }
                None => {
                    self.frontier[height] = Some(node);
                    break;
                }
            }
        }
    }
    fn root(&self) -> Fr {
        let mut right = None;
        for left in self.frontier.iter().flatten() {
            right = Some(match right {
                Some(r) => hash(*left, r),
                None => *left,
            });
        }
        right.unwrap_or(Fr::from(0u64))
    }
}
fn members(values: &[Value]) -> Result<Vec<Fr>, String> {
    let mut result = Vec::new();
    for value in values {
        let leaf = canonical(value.as_str().ok_or("not a string")?, true)?;
        if result.contains(&leaf) {
            return Err("duplicate".into());
        }
        result.push(leaf);
    }
    Ok(result)
}
fn main() {
    let path = std::env::args().nth(1).expect("vectors.json argument");
    let v: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(v["fieldModulus"].as_str().unwrap(), MODULUS);
    for value in v["invalidCommitments"].as_array().unwrap() {
        assert!(canonical(value.as_str().unwrap(), true).is_err());
    }
    assert!(members(&[Value::from("1"), Value::from("1")]).is_err());
    for id in v["identities"].as_array().unwrap() {
        assert_eq!(
            text(hash(field(&id["publicKey"][0]), field(&id["publicKey"][1]))),
            id["commitment"].as_str().unwrap()
        );
    }
    let mut path_count = 0;
    for tree in v["trees"].as_array().unwrap() {
        let leaves = members(tree["leaves"].as_array().unwrap()).unwrap();
        let expected = field(&tree["root"]);
        assert_eq!(root(&leaves), expected);
        let mut incremental = Incremental::default();
        assert_eq!(incremental.root(), field(&tree["prefixRoots"][0]));
        for (index, leaf) in leaves.iter().enumerate() {
            incremental.insert(*leaf);
            assert_eq!(incremental.root(), field(&tree["prefixRoots"][index + 1]));
            assert_eq!(incremental.root(), root(&leaves[..=index]));
        }
        let levels = layers(&leaves);
        for proof in tree["proofs"].as_array().unwrap() {
            let index = proof["leafIndex"].as_u64().unwrap() as usize;
            let mut at = index;
            let mut siblings = Vec::new();
            let mut compressed = 0;
            for level in levels.iter().take(levels.len() - 1) {
                if let Some(sibling) = level.get(at ^ 1) {
                    if at & 1 == 1 {
                        compressed |= 1 << siblings.len();
                    }
                    siblings.push(*sibling);
                }
                at /= 2;
            }
            let expected_siblings: Vec<_> = proof["siblings"]
                .as_array()
                .unwrap()
                .iter()
                .map(field)
                .collect();
            assert_eq!(siblings, expected_siblings);
            assert_eq!(compressed, proof["index"].as_u64().unwrap());
            let verify = |mut value: Fr| {
                for (bit, sibling) in siblings.iter().enumerate() {
                    value = if (compressed >> bit) & 1 == 1 {
                        hash(*sibling, value)
                    } else {
                        hash(value, *sibling)
                    };
                }
                value == expected
            };
            assert!(verify(leaves[index]));
            assert!(!verify(leaves[index] + Fr::from(1u64)));
            path_count += 1;
        }
    }
    // Conversion is exact, not silently reduced modulo the field.
    assert_eq!(
        canonical("1", true)
            .unwrap()
            .into_bigint()
            .to_bytes_be()
            .last(),
        Some(&1)
    );
    println!("PASS Rust: light-poseidon public-key commitments, batch/incremental roots at every prefix, {path_count} inclusion paths, malformed leaf rejection");
}
