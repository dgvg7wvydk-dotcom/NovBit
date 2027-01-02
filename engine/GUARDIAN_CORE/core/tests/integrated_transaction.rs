use std::collections::{HashMap, HashSet};
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use ed25519_dalek::{
    SigningKey, VerifyingKey, Signature, Signer,
};
use merlin::Transcript;
use rand::rngs::OsRng;

const UNIT: u64 = 100_000_000;
const MAX: u64 = 21_000_000 * UNIT;
const BITS: usize = 64;
const LIMIT: usize = 64;

type Id = [u8; 32];

#[derive(Clone, Debug)]
struct Output {
    id: Id,
    owner: Id,
    commitment: Id,
    lower: Vec<u8>,
    upper: Vec<u8>,
}

#[derive(Clone)]
struct Transaction {
    inputs: Vec<Id>,
    outputs: Vec<Output>,
    fee: u64,
    signatures: Vec<Signature>,
}

#[derive(Default, Clone, Debug)]
struct Ledger {
    unspent: HashMap<Id, Output>,
    known: HashSet<Id>,
}

fn valid_key(bytes: &Id) -> bool {
    match VerifyingKey::from_bytes(bytes) {
        Ok(key) => !key.is_weak(),
        Err(_) => false,
    }
}

fn make_output(
    id: Id,
    owner: Id,
    amount: u64,
    blind: Scalar,
) -> Output {
    assert!(amount <= MAX);

    let bp = BulletproofGens::new(BITS, 1);
    let pc = PedersenGens::default();

    let (lower, commitment) = RangeProof::prove_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-LOWER-V1"),
        amount, &blind, BITS,
    ).unwrap();

    let (upper, _) = RangeProof::prove_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-UPPER-V1"),
        MAX - amount, &(-blind), BITS,
    ).unwrap();

    Output {
        id,
        owner,
        commitment: commitment.to_bytes(),
        lower: lower.to_bytes(),
        upper: upper.to_bytes(),
    }
}

fn verify_output(o: &Output) -> bool {
    if o.id == [0u8; 32] ||
       !valid_key(&o.owner) ||
       o.lower.len() != 672 ||
       o.upper.len() != 672 {
        return false;
    }

    let c = CompressedRistretto(o.commitment);

    let point = match c.decompress() {
        Some(p) => p,
        None => return false,
    };

    let lower = match RangeProof::from_bytes(&o.lower) {
        Ok(p) => p,
        Err(_) => return false,
    };

    let upper = match RangeProof::from_bytes(&o.upper) {
        Ok(p) => p,
        Err(_) => return false,
    };

    let bp = BulletproofGens::new(BITS, 1);
    let pc = PedersenGens::default();

    let complement = (
        pc.commit(Scalar::from(MAX), Scalar::ZERO) - point
    ).compress();

    lower.verify_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-LOWER-V1"),
        &c, BITS,
    ).is_ok()
    &&
    upper.verify_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-UPPER-V1"),
        &complement, BITS,
    ).is_ok()
}

impl Transaction {
    fn payload(&self) -> Vec<u8> {
        let mut data = Vec::new();

        data.extend_from_slice(
            b"NOVBIT-V3.1-INTEGRATED-EXPERIMENTAL"
        );

        data.extend_from_slice(
            &(self.inputs.len() as u64).to_le_bytes()
        );

        for id in &self.inputs {
            data.extend_from_slice(id);
        }

        data.extend_from_slice(
            &(self.outputs.len() as u64).to_le_bytes()
        );

        for o in &self.outputs {
            data.extend_from_slice(&o.id);
            data.extend_from_slice(&o.owner);
            data.extend_from_slice(&o.commitment);

            data.extend_from_slice(
                &(o.lower.len() as u64).to_le_bytes()
            );
            data.extend_from_slice(&o.lower);

            data.extend_from_slice(
                &(o.upper.len() as u64).to_le_bytes()
            );
            data.extend_from_slice(&o.upper);
        }

        data.extend_from_slice(&self.fee.to_le_bytes());

        data
    }

    fn authorize(&mut self, keys: &[&SigningKey]) {
        let payload = self.payload();

        self.signatures = keys.iter()
            .map(|key| key.sign(&payload))
            .collect();
    }
}

impl Ledger {
    fn apply(&mut self, tx: &Transaction)
        -> Result<(), &'static str> {

        if tx.inputs.is_empty() ||
           tx.outputs.is_empty() ||
           tx.inputs.len() > LIMIT ||
           tx.outputs.len() > LIMIT ||
           tx.signatures.len() != tx.inputs.len() ||
           tx.fee > MAX {
            return Err("Invalid transaction structure");
        }

        let mut seen_inputs = HashSet::new();
        let mut seen_outputs = HashSet::new();

        for id in &tx.inputs {
            if !seen_inputs.insert(*id) {
                return Err("Duplicate input");
            }
        }

        for o in &tx.outputs {
            if !seen_outputs.insert(o.id) ||
               self.known.contains(&o.id) {
                return Err("Duplicate output identifier");
            }

            if o.lower.len() != 672 ||
               o.upper.len() != 672 {
                return Err("Invalid proof size");
            }
        }

        let payload = tx.payload();
        let mut balance = RistrettoPoint::identity();

        for (index, id) in tx.inputs.iter().enumerate() {
            let old = self.unspent.get(id)
                .ok_or("Unknown or spent input")?;

            let key = VerifyingKey::from_bytes(&old.owner)
                .map_err(|_| "Invalid owner key")?;

            if key.is_weak() ||
               key.verify_strict(
                   &payload,
                   &tx.signatures[index],
               ).is_err() {
                return Err("Unauthorized spend");
            }

            let point = CompressedRistretto(old.commitment)
                .decompress()
                .ok_or("Invalid input commitment")?;

            balance += point;
        }

        for o in &tx.outputs {
            if !verify_output(o) {
                return Err("Invalid confidential output");
            }

            let point = CompressedRistretto(o.commitment)
                .decompress()
                .ok_or("Invalid output commitment")?;

            balance -= point;
        }

        balance -= PedersenGens::default()
            .commit(Scalar::from(tx.fee), Scalar::ZERO);

        if balance != RistrettoPoint::identity() {
            return Err("Monetary imbalance");
        }

        // State changes only after every check succeeds.

        for id in &tx.inputs {
            self.unspent.remove(id);
        }

        for o in &tx.outputs {
            self.known.insert(o.id);
            self.unspent.insert(o.id, o.clone());
        }

        Ok(())
    }
}

fn fixture() -> (Ledger, Transaction, SigningKey, Scalar, Scalar) {
    let owner = SigningKey::generate(&mut OsRng);
    let receiver = SigningKey::generate(&mut OsRng);

    let a = Scalar::random(&mut OsRng);
    let b = Scalar::random(&mut OsRng);

    // Synthetic initial funds for testing only.
    let initial = make_output(
        [1u8; 32],
        owner.verifying_key().to_bytes(),
        100 * UNIT,
        a,
    );

    let mut ledger = Ledger::default();

    ledger.known.insert(initial.id);
    ledger.unspent.insert(initial.id, initial);

    let mut tx = Transaction {
        inputs: vec![[1u8; 32]],
        outputs: vec![
            make_output(
                [2u8; 32],
                receiver.verifying_key().to_bytes(),
                30 * UNIT,
                b,
            ),
            make_output(
                [3u8; 32],
                owner.verifying_key().to_bytes(),
                69 * UNIT,
                a - b,
            ),
        ],
        fee: UNIT,
        signatures: Vec::new(),
    };

    tx.authorize(&[&owner]);

    (ledger, tx, owner, a, b)
}

#[test]
fn valid_transaction() {
    let (mut l, tx, _, _, _) = fixture();

    assert!(l.apply(&tx).is_ok());
    assert_eq!(l.unspent.len(), 2);
    assert!(!l.unspent.contains_key(&[1u8; 32]));
}

#[test]
fn double_spend_rejected() {
    let (mut l, tx, _, _, _) = fixture();

    l.apply(&tx).unwrap();

    assert!(l.apply(&tx).is_err());
}

#[test]
fn unknown_input() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.inputs[0] = [99u8; 32];
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn unauthorized_owner() {
    let (mut l, mut tx, _, _, _) = fixture();

    let attacker = SigningKey::generate(&mut OsRng);
    tx.authorize(&[&attacker]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn missing_signature() {
    let (mut l, mut tx, _, _, _) = fixture();

    tx.signatures.clear();

    assert!(l.apply(&tx).is_err());
}

#[test]
fn duplicate_input() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.inputs.push(tx.inputs[0]);
    tx.authorize(&[&key, &key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn duplicate_output() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.outputs[1].id = tx.outputs[0].id;
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn reused_output_identifier() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.outputs[0].id = tx.inputs[0];
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn modified_destination() {
    let (mut l, mut tx, _, _, _) = fixture();

    tx.outputs[0].owner[0] ^= 1;

    assert!(l.apply(&tx).is_err());
}

#[test]
fn invalid_lower_proof() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.outputs[0].lower[0] ^= 1;
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn invalid_upper_proof() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.outputs[0].upper[0] ^= 1;
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn fraudulent_inflation() {
    let (mut l, mut tx, key, a, b) = fixture();

    tx.outputs[1] = make_output(
        [3u8; 32],
        key.verifying_key().to_bytes(),
        79 * UNIT,
        a - b,
    );

    tx.authorize(&[&key]);

    assert_eq!(
        l.apply(&tx),
        Err("Monetary imbalance")
    );
}

#[test]
fn incorrect_fee() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.fee += 1;
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn excessive_fee() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.fee = MAX + 1;
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn empty_inputs() {
    let (mut l, mut tx, _, _, _) = fixture();

    tx.inputs.clear();

    assert!(l.apply(&tx).is_err());
}

#[test]
fn empty_outputs() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.outputs.clear();
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn invalid_owner_key() {
    let (mut l, mut tx, key, _, _) = fixture();

    tx.outputs[0].owner = [0u8; 32];
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
}

#[test]
fn atomic_rejection() {
    let (mut l, mut tx, key, _, _) = fixture();

    let before = format!("{:?}", l);

    tx.outputs[1].upper[0] ^= 1;
    tx.authorize(&[&key]);

    assert!(l.apply(&tx).is_err());
    assert_eq!(format!("{:?}", l), before);
}

#[test]
fn valid_second_transaction() {
    let (mut l, tx, key, a, b) = fixture();

    l.apply(&tx).unwrap();

    let mut second = Transaction {
        inputs: vec![[3u8; 32]],
        outputs: vec![
            make_output(
                [4u8; 32],
                key.verifying_key().to_bytes(),
                68 * UNIT,
                a - b,
            ),
        ],
        fee: UNIT,
        signatures: Vec::new(),
    };

    second.authorize(&[&key]);

    assert!(l.apply(&second).is_ok());
    assert!(!l.unspent.contains_key(&[3u8; 32]));
}

#[test]
fn fork_isolation() {
    let (l, tx, _, _, _) = fixture();

    let mut candidate = l.clone();

    candidate.apply(&tx).unwrap();

    assert_eq!(l.unspent.len(), 1);
    assert_eq!(candidate.unspent.len(), 2);
}

#[test]
fn performance() {
    let (mut l, tx, _, _, _) = fixture();

    let start = std::time::Instant::now();

    assert!(l.apply(&tx).is_ok());

    println!(
        "Integrated transaction verification: {:?}",
        start.elapsed()
    );
}
