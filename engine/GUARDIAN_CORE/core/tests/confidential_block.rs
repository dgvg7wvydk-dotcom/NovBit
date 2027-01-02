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



const HALVING: u64 = 210_000;
const MAX_TRANSACTIONS: usize = 64;

fn block_reward(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }

    let halvings = height / HALVING;

    if halvings >= 64 {
        return 0;
    }

    (50 * UNIT) >> halvings
}

#[derive(Clone)]
struct CandidateBlock {
    height: u64,
    transactions: Vec<Transaction>,
    coinbase: Option<Output>,
    coinbase_blind: Scalar,
}

#[derive(Clone)]
struct ChainState {
    height: u64,
    issued: u64,
    ledger: Ledger,
}

impl ChainState {

    fn apply_block(
        &mut self,
        block: &CandidateBlock,
    ) -> Result<(), &'static str> {

        let next = self.height.checked_add(1)
            .ok_or("Height overflow")?;

        if block.height != next {
            return Err("Invalid block height");
        }

        if block.transactions.len() > MAX_TRANSACTIONS {
            return Err("Too many transactions");
        }

        // All changes are made on a temporary state.
        let mut candidate = self.ledger.clone();
        let mut fees = 0u64;

        for tx in &block.transactions {
            candidate.apply(tx)?;

            fees = fees.checked_add(tx.fee)
                .ok_or("Fee overflow")?;
        }

        let subsidy = block_reward(block.height);

        let allowed = subsidy.checked_add(fees)
            .ok_or("Reward overflow")?;

        let issued = self.issued.checked_add(subsidy)
            .ok_or("Supply overflow")?;

        if issued > MAX {
            return Err("Supply limit exceeded");
        }

        if allowed == 0 {
            if block.coinbase.is_some() {
                return Err("Unexpected coinbase");
            }
        } else {

            let output = block.coinbase.as_ref()
                .ok_or("Missing coinbase")?;

            if candidate.known.contains(&output.id) {
                return Err("Duplicate coinbase identifier");
            }

            if !verify_output(output) {
                return Err("Invalid coinbase output");
            }

            let expected = PedersenGens::default()
                .commit(
                    Scalar::from(allowed),
                    block.coinbase_blind,
                )
                .compress()
                .to_bytes();

            if output.commitment != expected {
                return Err("Incorrect coinbase amount");
            }

            candidate.known.insert(output.id);

            candidate.unspent.insert(
                output.id,
                output.clone(),
            );
        }

        // Commit only after all checks succeed.
        self.ledger = candidate;
        self.height = block.height;
        self.issued = issued;

        Ok(())
    }
}

fn block_fixture() -> (
    ChainState,
    CandidateBlock,
    SigningKey,
) {
    let (ledger, tx, _, _, _) = fixture();

    let miner = SigningKey::generate(&mut OsRng);
    let blind = Scalar::random(&mut OsRng);

    // Synthetic state: 100 test NOVBIT.
    // Not the real historical blockchain.
    let state = ChainState {
        height: 93,
        issued: 100 * UNIT,
        ledger,
    };

    let coinbase = make_output(
        [10u8; 32],
        miner.verifying_key().to_bytes(),
        51 * UNIT,
        blind,
    );

    let block = CandidateBlock {
        height: 94,
        transactions: vec![tx],
        coinbase: Some(coinbase),
        coinbase_blind: blind,
    };

    (state, block, miner)
}

fn set_coinbase(
    block: &mut CandidateBlock,
    miner: &SigningKey,
    amount: u64,
    id: Id,
) {
    block.coinbase = Some(make_output(
        id,
        miner.verifying_key().to_bytes(),
        amount,
        block.coinbase_blind,
    ));
}

#[test]
fn valid_confidential_block() {
    let (mut s, b, _) = block_fixture();

    assert!(s.apply_block(&b).is_ok());

    assert_eq!(s.height, 94);
    assert_eq!(s.issued, 150 * UNIT);
    assert_eq!(s.ledger.unspent.len(), 3);
}

#[test]
fn excessive_miner_reward() {
    let (mut s, mut b, miner) = block_fixture();

    set_coinbase(&mut b, &miner, 52 * UNIT, [10u8; 32]);

    assert_eq!(
        s.apply_block(&b),
        Err("Incorrect coinbase amount")
    );
}

#[test]
fn insufficient_miner_reward() {
    let (mut s, mut b, miner) = block_fixture();

    set_coinbase(&mut b, &miner, 50 * UNIT, [10u8; 32]);

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn fabricated_fees() {
    let (mut s, mut b, miner) = block_fixture();

    set_coinbase(&mut b, &miner, 100 * UNIT, [10u8; 32]);

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn missing_coinbase() {
    let (mut s, mut b, _) = block_fixture();

    b.coinbase = None;

    assert_eq!(
        s.apply_block(&b),
        Err("Missing coinbase")
    );
}

#[test]
fn invalid_coinbase_proof() {
    let (mut s, mut b, _) = block_fixture();

    b.coinbase.as_mut().unwrap().lower[0] ^= 1;

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn invalid_coinbase_blind() {
    let (mut s, mut b, _) = block_fixture();

    b.coinbase_blind += Scalar::ONE;

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn duplicate_coinbase_identifier() {
    let (mut s, mut b, miner) = block_fixture();

    set_coinbase(&mut b, &miner, 51 * UNIT, [2u8; 32]);

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn reused_spent_identifier() {
    let (mut s, mut b, miner) = block_fixture();

    set_coinbase(&mut b, &miner, 51 * UNIT, [1u8; 32]);

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn invalid_block_height() {
    let (mut s, mut b, _) = block_fixture();

    b.height = 95;

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn repeated_block() {
    let (mut s, b, _) = block_fixture();

    s.apply_block(&b).unwrap();

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn double_spend_inside_block() {
    let (mut s, mut b, _) = block_fixture();

    b.transactions.push(b.transactions[0].clone());

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn invalid_transaction_signature() {
    let (mut s, mut b, _) = block_fixture();

    b.transactions[0].signatures.clear();

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn invalid_transaction_proof() {
    let (mut s, mut b, _) = block_fixture();

    b.transactions[0].outputs[0].upper[0] ^= 1;

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn block_atomic_rejection() {
    let (mut s, mut b, miner) = block_fixture();

    let before_height = s.height;
    let before_issued = s.issued;
    let before_ledger = format!("{:?}", s.ledger);

    set_coinbase(&mut b, &miner, 100 * UNIT, [10u8; 32]);

    assert!(s.apply_block(&b).is_err());

    assert_eq!(s.height, before_height);
    assert_eq!(s.issued, before_issued);
    assert_eq!(format!("{:?}", s.ledger), before_ledger);
}

#[test]
fn late_transaction_failure_is_atomic() {
    let (mut s, mut b, _) = block_fixture();

    let before = format!("{:?}", s.ledger);

    b.transactions.push(b.transactions[0].clone());

    assert!(s.apply_block(&b).is_err());

    assert_eq!(s.height, 93);
    assert_eq!(s.issued, 100 * UNIT);
    assert_eq!(format!("{:?}", s.ledger), before);
}

#[test]
fn fees_are_not_new_issuance() {
    let (mut s, b, _) = block_fixture();

    s.apply_block(&b).unwrap();

    assert_eq!(s.issued, 150 * UNIT);
}

#[test]
fn empty_block_with_reward() {
    let (mut s, mut b, miner) = block_fixture();

    b.transactions.clear();

    set_coinbase(&mut b, &miner, 50 * UNIT, [10u8; 32]);

    assert!(s.apply_block(&b).is_ok());

    assert_eq!(s.issued, 150 * UNIT);
}

#[test]
fn halving_block() {
    let (mut s, mut b, miner) = block_fixture();

    s.height = 209_999;
    b.height = 210_000;

    b.transactions.clear();

    set_coinbase(&mut b, &miner, 25 * UNIT, [10u8; 32]);

    assert!(s.apply_block(&b).is_ok());

    assert_eq!(s.issued, 125 * UNIT);
}

#[test]
fn old_reward_after_halving() {
    let (mut s, mut b, miner) = block_fixture();

    s.height = 209_999;
    b.height = 210_000;

    b.transactions.clear();

    set_coinbase(&mut b, &miner, 50 * UNIT, [10u8; 32]);

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn maximum_supply_guard() {
    let (mut s, b, _) = block_fixture();

    s.issued = MAX;

    assert_eq!(
        s.apply_block(&b),
        Err("Supply limit exceeded")
    );
}

#[test]
fn excessive_transaction_count() {
    let (mut s, mut b, _) = block_fixture();

    b.transactions = vec![
        b.transactions[0].clone();
        MAX_TRANSACTIONS + 1
    ];

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn fork_state_isolation() {
    let (s, b, _) = block_fixture();

    let mut fork = s.clone();

    fork.apply_block(&b).unwrap();

    assert_eq!(s.height, 93);
    assert_eq!(fork.height, 94);
    assert_eq!(s.issued, 100 * UNIT);
    assert_eq!(fork.issued, 150 * UNIT);
}

#[test]
fn zero_subsidy_empty_block() {
    let (mut s, mut b, _) = block_fixture();

    s.height = 6_929_999;
    b.height = 6_930_000;

    b.transactions.clear();
    b.coinbase = None;

    assert!(s.apply_block(&b).is_ok());

    assert_eq!(s.issued, 100 * UNIT);
}

#[test]
fn unauthorized_reward_after_final_halving() {
    let (mut s, mut b, miner) = block_fixture();

    s.height = 6_929_999;
    b.height = 6_930_000;

    b.transactions.clear();

    set_coinbase(&mut b, &miner, UNIT, [10u8; 32]);

    assert!(s.apply_block(&b).is_err());
}

#[test]
fn fees_only_after_final_halving() {
    let (mut s, mut b, miner) = block_fixture();

    s.height = 6_929_999;
    b.height = 6_930_000;

    set_coinbase(&mut b, &miner, UNIT, [10u8; 32]);

    assert!(s.apply_block(&b).is_ok());

    assert_eq!(s.issued, 100 * UNIT);
}

#[test]
fn performance() {
    let (mut s, b, _) = block_fixture();

    let start = std::time::Instant::now();

    assert!(s.apply_block(&b).is_ok());

    println!(
        "Confidential block verification: {:?}",
        start.elapsed()
    );
}
