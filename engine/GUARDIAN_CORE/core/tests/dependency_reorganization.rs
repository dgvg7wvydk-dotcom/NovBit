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



const TARGET_SECONDS: u64 = 600;
const ADJUST_INTERVAL: u64 = 10;
const MIN_BITS: u32 = 1;
const MAX_BITS: u32 = 16;
const MAX_FUTURE_SECONDS: u64 = 120;

fn next_difficulty(
    current: u32,
    elapsed: u64
) -> Result<u32, &'static str> {

    if !(MIN_BITS..=MAX_BITS).contains(&current) {
        return Err("Invalid difficulty");
    }

    if elapsed == 0 {
        return Err("Invalid elapsed time");
    }

    let target = TARGET_SECONDS * ADJUST_INTERVAL;

    if elapsed <= target / 2 {
        Ok(current.saturating_add(1).min(MAX_BITS))
    } else if elapsed >= target * 2 {
        Ok(current.saturating_sub(1).max(MIN_BITS))
    } else {
        Ok(current)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DifficultyState {
    height: u64,
    bits: u32,
    last_time: u64,
    window_start: u64,
    blocks: u64,
}

impl DifficultyState {

    fn new(height: u64, bits: u32, time: u64)
        -> Result<Self, &'static str>
    {
        if !(MIN_BITS..=MAX_BITS).contains(&bits) {
            return Err("Invalid difficulty");
        }

        if time == 0 {
            return Err("Invalid timestamp");
        }

        Ok(Self {
            height,
            bits,
            last_time: time,
            window_start: time,
            blocks: 0,
        })
    }

    fn accept(
        &mut self,
        height: u64,
        timestamp: u64,
        claimed_bits: u32,
        now: u64
    ) -> Result<(), &'static str> {

        let mut candidate = self.clone();

        if self.height.checked_add(1) != Some(height) {
            return Err("Invalid height");
        }

        if claimed_bits != self.bits {
            return Err("Wrong difficulty");
        }

        if timestamp <= self.last_time {
            return Err("Non-increasing timestamp");
        }

        if timestamp > now.saturating_add(MAX_FUTURE_SECONDS) {
            return Err("Future timestamp");
        }

        candidate.height = height;
        candidate.last_time = timestamp;
        candidate.blocks += 1;

        if candidate.blocks == ADJUST_INTERVAL {

            let elapsed = timestamp
                .checked_sub(candidate.window_start)
                .ok_or("Invalid window")?;

            candidate.bits = next_difficulty(
                candidate.bits,
                elapsed
            )?;

            candidate.window_start = timestamp;
            candidate.blocks = 0;
        }

        *self = candidate;

        Ok(())
    }
}



#[derive(Clone)]
struct ConsensusBlock {
    block: LinkedBlock,
    timestamp: u64,
    bits: u32,
    hash: Id,
}

impl ConsensusBlock {

    fn calculate_hash(&self) -> Id {

        let mut data = Vec::new();

        data.extend_from_slice(
            b"NOVBIT-INTEGRATED-CONSENSUS-V1"
        );

        data.extend_from_slice(
            &self.block.calculate_hash()
        );

        data.extend_from_slice(
            &self.timestamp.to_le_bytes()
        );

        data.extend_from_slice(
            &self.bits.to_le_bytes()
        );

        hash_bytes(&data)
    }

    fn seal(&mut self) {
        self.block.seal();
        self.hash = self.calculate_hash();
    }
}

fn mine_consensus(
    block: &mut ConsensusBlock
) -> Result<u64, &'static str> {

    if !valid_difficulty(block.bits) {
        return Err("Invalid difficulty");
    }

    let mut candidate = block.clone();

    for attempt in 0..2_000_000u64 {

        candidate.block.nonce = block.block.nonce
            .checked_add(attempt)
            .ok_or("Nonce overflow")?;

        candidate.seal();

        if meets_pow(&candidate.hash, candidate.bits) {
            *block = candidate;
            return Ok(attempt + 1);
        }
    }

    Err("Mining limit reached")
}

#[derive(Clone)]
struct IntegratedConsensus {
    chain: MatureChain,
    difficulty: DifficultyState,
    work: u128,
    tip: Id,
}

impl IntegratedConsensus {

    fn apply(
        &mut self,
        block: &ConsensusBlock,
        now: u64
    ) -> Result<(), &'static str> {

        let mut candidate = self.clone();

        if block.block.previous != self.tip {
            return Err("Wrong parent");
        }

        if block.block.hash != block.block.calculate_hash() {
            return Err("Invalid inner hash");
        }

        if block.hash != block.calculate_hash() {
            return Err("Invalid consensus hash");
        }

        candidate.difficulty.accept(
            block.block.body.height,
            block.timestamp,
            block.bits,
            now
        )?;

        if !meets_pow(&block.hash, block.bits) {
            return Err("Invalid proof of work");
        }

        let work = 1u128.checked_shl(block.bits)
            .ok_or("Work overflow")?;

        candidate.work = candidate.work
            .checked_add(work)
            .ok_or("Cumulative work overflow")?;

        candidate.chain.apply(&block.block)?;

        candidate.tip = block.hash;
        candidate.chain.chain.tip = block.hash;

        *self = candidate;

        Ok(())
    }
}

fn consensus_fixture()
    -> (IntegratedConsensus, ConsensusBlock, SigningKey)
{
    let (chain, block, miner) = maturity_fixture();

    let tip = chain.chain.tip;

    let state = IntegratedConsensus {
        chain,
        difficulty: DifficultyState::new(
            93, 8, 100_000
        ).unwrap(),
        work: 0,
        tip,
    };

    let mut candidate = ConsensusBlock {
        block,
        timestamp: 100_600,
        bits: 8,
        hash: [0; 32],
    };

    candidate.seal();

    (state, candidate, miner)
}

fn next_consensus_block(
    state: &IntegratedConsensus,
    miner: &SigningKey,
    seconds: u64
) -> ConsensusBlock {

    let block = next_empty_block(
        &state.chain.chain,
        miner
    );

    let mut candidate = ConsensusBlock {
        block,
        timestamp: state.difficulty.last_time + seconds,
        bits: state.difficulty.bits,
        hash: [0; 32],
    };

    candidate.seal();

    candidate
}



const MAX_BRANCH_BLOCKS: usize = 256;

#[derive(Clone)]
struct ForkManager {
    checkpoint: IntegratedConsensus,
    active: IntegratedConsensus,
    blocks: Vec<ConsensusBlock>,
}

impl ForkManager {

    fn new(checkpoint: IntegratedConsensus) -> Self {

        Self {
            active: checkpoint.clone(),
            checkpoint,
            blocks: Vec::new(),
        }
    }

    fn validate_branch(
        &self,
        blocks: &[ConsensusBlock],
        now: u64
    ) -> Result<IntegratedConsensus, &'static str> {

        if blocks.len() > MAX_BRANCH_BLOCKS {
            return Err("Branch too large");
        }

        let mut state = self.checkpoint.clone();

        for block in blocks {
            state.apply(block, now)?;
        }

        Ok(state)
    }

    fn offer(
        &mut self,
        blocks: &[ConsensusBlock],
        now: u64
    ) -> Result<bool, &'static str> {

        let candidate = self.validate_branch(
            blocks, now
        )?;

        if candidate.work <= self.active.work {
            return Ok(false);
        }

        self.active = candidate;
        self.blocks = blocks.to_vec();

        Ok(true)
    }
}

fn fork_fixture()
    -> (ForkManager, ConsensusBlock, SigningKey)
{
    let (state, block, miner) = consensus_fixture();

    (ForkManager::new(state), block, miner)
}

fn build_branch(
    checkpoint: &IntegratedConsensus,
    miner: &SigningKey,
    count: usize,
    seconds: u64
) -> Vec<ConsensusBlock> {

    let mut state = checkpoint.clone();
    let mut blocks = Vec::new();

    for _ in 0..count {

        let mut block = next_consensus_block(
            &state, miner, seconds
        );

        mine_consensus(&mut block).unwrap();

        state.apply(
            &block, block.timestamp
        ).unwrap();

        blocks.push(block);
    }

    blocks
}



const MAX_MEMPOOL: usize = 256;

#[derive(Clone, Default)]
struct Mempool {
    transactions: Vec<Transaction>,
}

fn mempool_id(tx: &Transaction) -> Id {
    hash_bytes(&tx.payload())
}

impl Mempool {

    fn validate_pending(
        ledger: &mut Ledger,
        state: &IntegratedConsensus,
        tx: &Transaction
    ) -> Result<(), &'static str> {

        let height = state.chain.chain.state.height
            .checked_add(1)
            .ok_or("Height overflow")?;

        for input in &tx.inputs {

            if let Some(created) =
                state.chain.coinbase_heights.get(input)
            {
                if !is_mature(*created, height) {
                    return Err("Immature reward");
                }
            }
        }

        ledger.apply(tx)
    }

    fn add(
        &mut self,
        state: &IntegratedConsensus,
        tx: Transaction
    ) -> Result<(), &'static str> {

        if self.transactions.len() >= MAX_MEMPOOL {
            return Err("Mempool full");
        }

        let id = mempool_id(&tx);

        if self.transactions.iter().any(
            |existing| mempool_id(existing) == id
        ) {
            return Err("Duplicate transaction");
        }

        let mut ledger =
            state.chain.chain.state.ledger.clone();

        for existing in &self.transactions {

            Self::validate_pending(
                &mut ledger,
                state,
                existing
            )?;
        }

        Self::validate_pending(
            &mut ledger,
            state,
            &tx
        )?;

        self.transactions.push(tx);

        Ok(())
    }

    fn rebuild(
        &mut self,
        state: &IntegratedConsensus,
        abandoned: &[ConsensusBlock],
        confirmed: &[ConsensusBlock]
    ) {

        let confirmed_ids: HashSet<Id> = confirmed
            .iter()
            .flat_map(
                |block| block.block.body.transactions.iter()
            )
            .map(mempool_id)
            .collect();

        let mut candidates = Vec::new();

        for block in abandoned {

            for tx in &block.block.body.transactions {
                candidates.push(tx.clone());
            }
        }

        candidates.extend(
            self.transactions.iter().cloned()
        );

        let mut rebuilt = Mempool::default();

        for tx in candidates {

            if confirmed_ids.contains(
                &mempool_id(&tx)
            ) {
                continue;
            }

            let _ = rebuilt.add(state, tx);
        }

        *self = rebuilt;
    }
}



fn dependency_fixture()
    -> (IntegratedConsensus, Transaction, Transaction)
{
    let (ledger, original, alice, a, b) = fixture();

    let (mut state, _, _) = consensus_fixture();

    state.chain.chain.state.ledger = ledger;
    state.chain.coinbase_heights.clear();

    let bob = SigningKey::generate(&mut OsRng);
    let charles = SigningKey::generate(&mut OsRng);

    let c = Scalar::random(&mut OsRng);

    let mut parent = original.clone();

    parent.outputs = vec![
        make_output(
            [30; 32],
            bob.verifying_key().to_bytes(),
            30 * UNIT,
            b
        ),
        make_output(
            [31; 32],
            alice.verifying_key().to_bytes(),
            69 * UNIT,
            a - b
        ),
    ];

    parent.fee = UNIT;

    parent.signatures = vec![
        alice.sign(&parent.payload())
    ];

    let mut child = parent.clone();

    child.inputs = vec![[30; 32]];

    child.outputs = vec![
        make_output(
            [32; 32],
            charles.verifying_key().to_bytes(),
            20 * UNIT,
            c
        ),
        make_output(
            [33; 32],
            bob.verifying_key().to_bytes(),
            9 * UNIT,
            b - c
        ),
    ];

    child.fee = UNIT;

    child.signatures = vec![
        bob.sign(&child.payload())
    ];

    (state, parent, child)
}



fn dependency_block(
    state: &IntegratedConsensus,
    miner: &SigningKey,
    transactions: Vec<Transaction>,
    id: Id
) -> ConsensusBlock {

    let mut block =
        next_consensus_block(state, miner, 600);

    let fees: u64 =
        transactions.iter().map(|tx| tx.fee).sum();

    let reward =
        block_reward(block.block.body.height) + fees;

    block.block.body.transactions = transactions;

    set_coinbase(
        &mut block.block.body,
        miner,
        reward,
        id
    );

    block.seal();

    mine_consensus(&mut block).unwrap();

    block
}

fn dependency_fork_fixture()
    -> (
        ForkManager,
        ConsensusBlock,
        Transaction,
        Transaction,
        SigningKey
    )
{
    let (state, parent, child) =
        dependency_fixture();

    let miner = SigningKey::generate(&mut OsRng);

    let block = dependency_block(
        &state,
        &miner,
        vec![parent.clone(), child.clone()],
        [80; 32]
    );

    (
        ForkManager::new(state),
        block,
        parent,
        child,
        miner
    )
}

#[test]
fn reorg_dependency_valid_block() {

    let (mut manager, block, _, _, _) =
        dependency_fork_fixture();

    assert!(
        manager.offer(
            &[block],
            200_000
        ).unwrap()
    );

    let ledger =
        &manager.active.chain.chain.state.ledger;

    assert!(!ledger.unspent.contains_key(&[1; 32]));
    assert!(!ledger.unspent.contains_key(&[30; 32]));

    assert!(ledger.unspent.contains_key(&[31; 32]));
    assert!(ledger.unspent.contains_key(&[32; 32]));
    assert!(ledger.unspent.contains_key(&[33; 32]));
}

#[test]
fn reorg_dependency_both_recovered() {

    let (mut manager, block, parent, child, miner) =
        dependency_fork_fixture();

    let old_branch = vec![block];

    manager.offer(&old_branch, 200_000).unwrap();

    let new_branch = build_branch(
        &manager.checkpoint,
        &miner,
        2,
        600
    );

    assert!(
        manager.offer(
            &new_branch,
            200_000
        ).unwrap()
    );

    let mut pool = Mempool::default();

    pool.rebuild(
        &manager.active,
        &old_branch,
        &new_branch
    );

    assert_eq!(pool.transactions.len(), 2);

    assert_eq!(
        mempool_id(&pool.transactions[0]),
        mempool_id(&parent)
    );

    assert_eq!(
        mempool_id(&pool.transactions[1]),
        mempool_id(&child)
    );

    println!("Abandoned dependent transactions: 2");
    println!("Recovered dependent transactions: 2");
    println!("Recovery order: parent then child");
    println!("Dependency recovery: OK");
}

#[test]
fn reorg_dependency_confirmed_parent() {

    let (mut manager, block, parent, child, miner) =
        dependency_fork_fixture();

    let old_branch = vec![block];

    manager.offer(&old_branch, 200_000).unwrap();

    let first = dependency_block(
        &manager.checkpoint,
        &miner,
        vec![parent],
        [81; 32]
    );

    let mut candidate = manager.checkpoint.clone();

    candidate.apply(&first, 200_000).unwrap();

    let mut second =
        next_consensus_block(&candidate, &miner, 600);

    mine_consensus(&mut second).unwrap();

    let new_branch = vec![first, second];

    assert!(
        manager.offer(
            &new_branch,
            200_000
        ).unwrap()
    );

    let mut pool = Mempool::default();

    pool.rebuild(
        &manager.active,
        &old_branch,
        &new_branch
    );

    assert_eq!(pool.transactions.len(), 1);

    assert_eq!(
        mempool_id(&pool.transactions[0]),
        mempool_id(&child)
    );
}

#[test]
fn reorg_dependency_both_confirmed() {

    let (mut manager, block, _, _, miner) =
        dependency_fork_fixture();

    let old_branch = vec![block.clone()];

    manager.offer(&old_branch, 200_000).unwrap();

    let mut second =
        next_consensus_block(
            &manager.active,
            &miner,
            600
        );

    mine_consensus(&mut second).unwrap();

    let new_branch = vec![block, second];

    assert!(
        manager.offer(
            &new_branch,
            200_000
        ).unwrap()
    );

    let mut pool = Mempool::default();

    pool.rebuild(
        &manager.active,
        &old_branch,
        &new_branch
    );

    assert!(pool.transactions.is_empty());
}

#[test]
fn reorg_dependency_invalid_order_rejected() {

    let (mut manager, _, parent, child, miner) =
        dependency_fork_fixture();

    let invalid = dependency_block(
        &manager.checkpoint,
        &miner,
        vec![child, parent],
        [82; 32]
    );

    let old_tip = manager.active.tip;
    let old_work = manager.active.work;

    assert!(
        manager.offer(
            &[invalid],
            200_000
        ).is_err()
    );

    assert_eq!(manager.active.tip, old_tip);
    assert_eq!(manager.active.work, old_work);
    assert!(manager.blocks.is_empty());
}

#[test]
fn reorg_dependency_no_duplicate_recovery() {

    let (mut manager, block, _, _, miner) =
        dependency_fork_fixture();

    let old_branch = vec![block];

    manager.offer(&old_branch, 200_000).unwrap();

    let new_branch = build_branch(
        &manager.checkpoint,
        &miner,
        2,
        600
    );

    manager.offer(&new_branch, 200_000).unwrap();

    let mut pool = Mempool::default();

    for _ in 0..3 {

        pool.rebuild(
            &manager.active,
            &old_branch,
            &new_branch
        );
    }

    assert_eq!(pool.transactions.len(), 2);
}

#[test]
fn reorg_dependency_reward_conservation() {

    let (mut manager, block, _, _, miner) =
        dependency_fork_fixture();

    let initial_issued =
        manager.checkpoint.chain.chain.state.issued;

    manager.offer(&[block], 200_000).unwrap();

    assert_eq!(
        manager.active.chain.chain.state.issued,
        initial_issued + 50 * UNIT
    );

    let new_branch = build_branch(
        &manager.checkpoint,
        &miner,
        2,
        600
    );

    manager.offer(&new_branch, 200_000).unwrap();

    assert_eq!(
        manager.active.chain.chain.state.issued,
        initial_issued + 100 * UNIT
    );

    assert!(
        !manager.active.chain.chain.state.ledger
            .unspent.contains_key(&[80; 32])
    );

    println!("Abandoned mining reward removed");
    println!("Fees are not additional monetary issuance");
    println!("Monetary issuance after reorganization: OK");
}

#[test]
fn reorg_dependency_reconfirmation() {

    let (mut manager, block, _, _, miner) =
        dependency_fork_fixture();

    let old_branch = vec![block];

    manager.offer(&old_branch, 200_000).unwrap();

    let mut new_branch = build_branch(
        &manager.checkpoint,
        &miner,
        2,
        600
    );

    manager.offer(&new_branch, 200_000).unwrap();

    let mut pool = Mempool::default();

    pool.rebuild(
        &manager.active,
        &old_branch,
        &new_branch
    );

    assert_eq!(pool.transactions.len(), 2);

    let final_block = dependency_block(
        &manager.active,
        &miner,
        pool.transactions.clone(),
        [83; 32]
    );

    let previous_branch = new_branch.clone();

    new_branch.push(final_block);

    assert!(
        manager.offer(
            &new_branch,
            200_000
        ).unwrap()
    );

    pool.rebuild(
        &manager.active,
        &previous_branch,
        &new_branch
    );

    assert!(pool.transactions.is_empty());

    let ledger =
        &manager.active.chain.chain.state.ledger;

    assert!(!ledger.unspent.contains_key(&[1; 32]));
    assert!(ledger.unspent.contains_key(&[32; 32]));

    println!("Recovered transactions mined again: 2");
    println!("Pending transactions remaining: 0");
    println!("Full reconfirmation: OK");
}

