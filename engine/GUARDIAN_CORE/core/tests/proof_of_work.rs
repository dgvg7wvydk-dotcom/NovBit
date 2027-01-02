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



use sha2::{Digest, Sha256};

const BLOCK_DOMAIN: &[u8] =
    b"NOVBIT-V3.1-BLOCK-EXPERIMENTAL-V1";

fn hash_bytes(data: &[u8]) -> Id {
    Sha256::digest(data).into()
}

fn append_bytes(data: &mut Vec<u8>, value: &[u8]) {
    data.extend_from_slice(
        &(value.len() as u64).to_le_bytes()
    );
    data.extend_from_slice(value);
}

fn append_output(data: &mut Vec<u8>, output: &Output) {
    data.extend_from_slice(&output.id);
    data.extend_from_slice(&output.owner);
    data.extend_from_slice(&output.commitment);

    append_bytes(data, &output.lower);
    append_bytes(data, &output.upper);
}

#[derive(Clone)]
struct LinkedBlock {
    previous: Id,
    nonce: u64,
    body: CandidateBlock,
    hash: Id,
}

impl LinkedBlock {

    fn calculate_hash(&self) -> Id {
        let mut data = Vec::new();

        append_bytes(&mut data, BLOCK_DOMAIN);

        data.extend_from_slice(&self.previous);

        data.extend_from_slice(
            &self.body.height.to_le_bytes()
        );

        data.extend_from_slice(
            &self.nonce.to_le_bytes()
        );

        data.extend_from_slice(
            &(self.body.transactions.len() as u64)
                .to_le_bytes()
        );

        for tx in &self.body.transactions {
            append_bytes(&mut data, &tx.payload());

            data.extend_from_slice(
                &(tx.signatures.len() as u64)
                    .to_le_bytes()
            );

            for signature in &tx.signatures {
                data.extend_from_slice(
                    &signature.to_bytes()
                );
            }
        }

        match &self.body.coinbase {
            Some(output) => {
                data.push(1);
                append_output(&mut data, output);
            }
            None => {
                data.push(0);
            }
        }

        data.extend_from_slice(
            &self.body.coinbase_blind.to_bytes()
        );

        hash_bytes(&data)
    }

    fn seal(&mut self) {
        self.hash = self.calculate_hash();
    }

    fn new(previous: Id, body: CandidateBlock) -> Self {
        let mut block = Self {
            previous,
            nonce: 0,
            body,
            hash: [0u8; 32],
        };

        block.seal();
        block
    }
}

#[derive(Clone)]
struct LinkedChain {
    state: ChainState,
    tip: Id,
}

impl LinkedChain {

    fn apply(&mut self, block: &LinkedBlock)
        -> Result<(), &'static str> {

        if block.previous != self.tip {
            return Err("Invalid previous hash");
        }

        if block.hash != block.calculate_hash() {
            return Err("Invalid block hash");
        }

        self.state.apply_block(&block.body)?;

        self.tip = block.hash;

        Ok(())
    }
}

fn linked_fixture() -> (
    LinkedChain,
    LinkedBlock,
    SigningKey,
) {
    let (state, body, miner) = block_fixture();

    // Synthetic checkpoint, not the historical chain.
    let tip = hash_bytes(
        b"NOVBIT-EXPERIMENTAL-CHECKPOINT"
    );

    let chain = LinkedChain {
        state,
        tip,
    };

    let block = LinkedBlock::new(tip, body);

    (chain, block, miner)
}

fn next_empty_block(
    chain: &LinkedChain,
    miner: &SigningKey,
) -> LinkedBlock {

    let height = chain.state.height + 1;
    let blind = Scalar::random(&mut OsRng);

    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&height.to_le_bytes());

    let coinbase = make_output(
        id,
        miner.verifying_key().to_bytes(),
        block_reward(height),
        blind,
    );

    let body = CandidateBlock {
        height,
        transactions: Vec::new(),
        coinbase: Some(coinbase),
        coinbase_blind: blind,
    };

    LinkedBlock::new(chain.tip, body)
}



const COINBASE_MATURITY: u64 = 100;

fn is_mature(created: u64, spending: u64) -> bool {
    spending.checked_sub(created)
        .map(|age| age >= COINBASE_MATURITY)
        .unwrap_or(false)
}

#[derive(Clone)]
struct MatureChain {
    chain: LinkedChain,
    coinbase_heights: HashMap<Id, u64>,
}

impl MatureChain {
    fn apply(&mut self, block: &LinkedBlock)
        -> Result<(), &'static str>
    {
        let mut candidate = self.clone();
        let height = block.body.height;

        for tx in &block.body.transactions {
            for input in &tx.inputs {
                if let Some(created) =
                    candidate.coinbase_heights.get(input)
                {
                    if !is_mature(*created, height) {
                        return Err("Immature coinbase");
                    }
                }
            }
        }

        candidate.chain.apply(block)?;

        if let Some(output) = &block.body.coinbase {
            candidate.coinbase_heights.insert(
                output.id, height
            );
        }

        *self = candidate;
        Ok(())
    }
}

fn maturity_fixture()
    -> (MatureChain, LinkedBlock, SigningKey)
{
    let (chain, block, miner) = linked_fixture();

    (
        MatureChain {
            chain,
            coinbase_heights: HashMap::new(),
        },
        block,
        miner
    )
}



const TEST_BITS: u32 = 8;
const MAX_TEST_BITS: u32 = 16;

fn leading_zero_bits(hash: &Id) -> u32 {
    let mut total = 0;

    for byte in hash {
        if *byte == 0 {
            total += 8;
        } else {
            total += byte.leading_zeros();
            break;
        }
    }

    total
}

fn valid_difficulty(bits: u32) -> bool {
    bits >= 1 && bits <= MAX_TEST_BITS
}

fn meets_pow(hash: &Id, bits: u32) -> bool {
    valid_difficulty(bits)
        && leading_zero_bits(hash) >= bits
}

fn mine_pow(
    block: &mut LinkedBlock,
    bits: u32,
    max_attempts: u64
) -> Result<u64, &'static str> {

    if !valid_difficulty(bits) {
        return Err("Invalid difficulty");
    }

    let mut candidate = block.clone();

    for attempt in 0..max_attempts {

        candidate.nonce = block.nonce
            .checked_add(attempt)
            .ok_or("Nonce overflow")?;

        candidate.seal();

        if meets_pow(&candidate.hash, bits) {
            *block = candidate;
            return Ok(attempt + 1);
        }
    }

    Err("Mining limit reached")
}

#[derive(Clone)]
struct PowChain {
    chain: MatureChain,
}

impl PowChain {

    fn apply(&mut self, block: &LinkedBlock)
        -> Result<(), &'static str>
    {
        if block.hash != block.calculate_hash() {
            return Err("Invalid hash");
        }

        // Difficulty imposed by consensus,
        // never selected by the submitting miner.

        if !meets_pow(&block.hash, TEST_BITS) {
            return Err("Invalid proof of work");
        }

        self.chain.apply(block)
    }
}

fn pow_fixture()
    -> (PowChain, LinkedBlock, SigningKey)
{
    let (chain, block, miner) = maturity_fixture();

    (PowChain { chain }, block, miner)
}

fn mine_test(block: &mut LinkedBlock) {
    mine_pow(block, TEST_BITS, 1_000_000)
        .unwrap();
}

#[test]
fn pow_zero_hash() {
    assert_eq!(leading_zero_bits(&[0; 32]), 256);
}

#[test]
fn pow_nonzero_first_bit() {
    let mut hash = [0; 32];
    hash[0] = 128;

    assert_eq!(leading_zero_bits(&hash), 0);
}

#[test]
fn pow_eight_zero_bits() {
    let mut hash = [0; 32];
    hash[1] = 128;

    assert_eq!(leading_zero_bits(&hash), 8);
}

#[test]
fn pow_partial_byte() {
    let mut hash = [0; 32];
    hash[1] = 16;

    assert_eq!(leading_zero_bits(&hash), 11);
}

#[test]
fn pow_exact_target() {
    let mut hash = [0; 32];
    hash[1] = 128;

    assert!(meets_pow(&hash, 8));
    assert!(!meets_pow(&hash, 9));
}

#[test]
fn pow_zero_difficulty_rejected() {
    assert!(!meets_pow(&[0; 32], 0));
}

#[test]
fn pow_excessive_difficulty_rejected() {
    assert!(!meets_pow(&[0; 32], 17));
    assert!(!meets_pow(&[0; 32], 257));
}

#[test]
fn pow_real_mining() {
    let (_, mut block, _) = pow_fixture();

    let attempts = mine_pow(
        &mut block, TEST_BITS, 1_000_000
    ).unwrap();

    assert!(attempts > 0);
    assert!(meets_pow(&block.hash, TEST_BITS));
    assert_eq!(block.hash, block.calculate_hash());
}

#[test]
fn pow_valid_block_accepted() {
    let (mut chain, mut block, _) = pow_fixture();

    mine_test(&mut block);

    assert!(chain.apply(&block).is_ok());
    assert_eq!(chain.chain.chain.state.height, 94);
}

#[test]
fn pow_unmined_block_rejected() {
    let (mut chain, mut block, _) = pow_fixture();

    while meets_pow(&block.hash, TEST_BITS) {
        block.nonce += 1;
        block.seal();
    }

    assert_eq!(
        chain.apply(&block),
        Err("Invalid proof of work")
    );
}

#[test]
fn pow_forged_hash_rejected() {
    let (mut chain, mut block, _) = pow_fixture();

    block.hash = [0; 32];

    assert_eq!(
        chain.apply(&block),
        Err("Invalid hash")
    );
}

#[test]
fn pow_modified_nonce_rejected() {
    let (mut chain, mut block, _) = pow_fixture();

    mine_test(&mut block);
    block.nonce ^= 1;

    assert!(chain.apply(&block).is_err());
}

#[test]
fn pow_modified_reward_rejected() {
    let (mut chain, mut block, miner) = pow_fixture();

    set_coinbase(
        &mut block.body,
        &miner,
        100 * UNIT,
        [10; 32]
    );

    mine_test(&mut block);

    assert!(chain.apply(&block).is_err());
}

#[test]
fn pow_wrong_parent_rejected() {
    let (mut chain, mut block, _) = pow_fixture();

    block.previous = [99; 32];

    mine_test(&mut block);

    assert!(chain.apply(&block).is_err());
}

#[test]
fn pow_replay_rejected() {
    let (mut chain, mut block, _) = pow_fixture();

    mine_test(&mut block);

    assert!(chain.apply(&block).is_ok());
    assert!(chain.apply(&block).is_err());
}

#[test]
fn pow_mining_limit() {
    let (_, mut block, _) = pow_fixture();

    let original = block.hash;

    assert!(mine_pow(
        &mut block, TEST_BITS, 0
    ).is_err());

    assert_eq!(block.hash, original);
}

#[test]
fn pow_invalid_mining_difficulty() {
    let (_, mut block, _) = pow_fixture();

    assert!(mine_pow(
        &mut block, 0, 100
    ).is_err());
}

#[test]
fn pow_atomic_rejection() {
    let (mut chain, mut block, _) = pow_fixture();

    let tip = chain.chain.chain.tip;
    let issued = chain.chain.chain.state.issued;

    block.hash = [0; 32];

    assert!(chain.apply(&block).is_err());

    assert_eq!(chain.chain.chain.tip, tip);
    assert_eq!(
        chain.chain.chain.state.issued, issued
    );
}

#[test]
fn pow_three_consecutive_blocks() {
    let (mut chain, mut block, miner) = pow_fixture();

    mine_test(&mut block);
    chain.apply(&block).unwrap();

    for _ in 0..2 {
        let mut next = next_empty_block(
            &chain.chain.chain, &miner
        );

        mine_test(&mut next);
        chain.apply(&next).unwrap();
    }

    assert_eq!(chain.chain.chain.state.height, 96);
}

#[test]
fn pow_maturity_still_enforced() {
    let (mut chain, mut block, _) = pow_fixture();

    let input = block.body.transactions[0].inputs[0];

    chain.chain.coinbase_heights.insert(input, 93);

    mine_test(&mut block);

    assert_eq!(
        chain.apply(&block),
        Err("Immature coinbase")
    );
}

#[test]
fn pow_performance() {
    let (_, mut block, _) = pow_fixture();

    let start = std::time::Instant::now();

    let attempts = mine_pow(
        &mut block, TEST_BITS, 1_000_000
    ).unwrap();

    let elapsed = start.elapsed();

    println!("Difficulty bits: {}", TEST_BITS);
    println!("Mining attempts: {}", attempts);
    println!("Mining duration: {:?}", elapsed);
    println!("Valid nonce: {}", block.nonce);
    println!("Valid block hash: {:02x?}", block.hash);

    assert!(meets_pow(&block.hash, TEST_BITS));
}

