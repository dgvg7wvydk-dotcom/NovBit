use sha2::{Digest, Sha256};

use crate::quantum::HybridPublicKey;

use crate::quantum_replay::{
    Id, NETWORK, VERSION
};

use crate::quantum_transaction::SignedTransaction;

use crate::quantum_ledger::QuantumLedger;

use crate::quantum_ledger::quantum_ledger_persistence::encode;

pub const MAX_TRANSACTIONS: usize = 64;
pub const MAX_BLOCK_BYTES: usize = 1024 * 1024;
pub const MAX_FUTURE_SECONDS: u64 = 120;

const DOMAIN: &[u8] = b"NOVBIT-QUANTUM-BLOCK-V1";

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

fn append(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(
        &(value.len() as u64).to_le_bytes()
    );
    bytes.extend_from_slice(value);
}

pub fn state_root(
    ledger: &QuantumLedger
) -> Result<Id, &'static str> {
    let mut bytes =
        b"NOVBIT-QUANTUM-STATE-V1".to_vec();

    bytes.extend_from_slice(&encode(ledger)?);

    Ok(digest(&bytes))
}

#[derive(Clone)]
pub struct BlockEntry {
    pub transaction: SignedTransaction,
    pub public: HybridPublicKey,
}

#[derive(Clone)]
pub struct QuantumBlock {
    pub network: Vec<u8>,
    pub version: u32,
    pub chain_id: Id,
    pub height: u64,
    pub previous: Id,
    pub timestamp: u64,
    pub entries: Vec<BlockEntry>,
    pub state_root: Id,
    pub hash: Id,
}

impl QuantumBlock {

    pub fn canonical_bytes(
        &self
    ) -> Result<Vec<u8>, &'static str> {

        if self.network != NETWORK {
            return Err("wrong network");
        }

        if self.version != VERSION {
            return Err("wrong version");
        }

        if self.chain_id == [0; 32] ||
           self.previous == [0; 32] ||
           self.height == 0 ||
           self.timestamp == 0 {
            return Err("invalid header");
        }

        if self.entries.len() > MAX_TRANSACTIONS {
            return Err("too many transactions");
        }

        let mut bytes = DOMAIN.to_vec();

        append(&mut bytes, &self.network);

        bytes.extend_from_slice(
            &self.version.to_le_bytes()
        );

        bytes.extend_from_slice(&self.chain_id);
        bytes.extend_from_slice(&self.previous);

        bytes.extend_from_slice(
            &self.height.to_le_bytes()
        );

        bytes.extend_from_slice(
            &self.timestamp.to_le_bytes()
        );

        bytes.extend_from_slice(&self.state_root);

        bytes.extend_from_slice(
            &(self.entries.len() as u64).to_le_bytes()
        );

        for entry in &self.entries {

            let tx = &entry.transaction;

            append(
                &mut bytes,
                &tx.transaction.canonical_bytes()?
            );

            append(
                &mut bytes,
                &tx.authorization.authorization
                    .canonical_bytes()?
            );

            bytes.extend_from_slice(
                &entry.public.classical
            );

            bytes.extend_from_slice(
                &entry.public.quantum
            );

            bytes.extend_from_slice(
                &tx.authorization.signature.classical
            );

            bytes.extend_from_slice(
                &tx.authorization.signature.quantum
            );

            if bytes.len() > MAX_BLOCK_BYTES {
                return Err("block too large");
            }
        }

        Ok(bytes)
    }

    pub fn calculate_hash(
        &self
    ) -> Result<Id, &'static str> {
        Ok(digest(&self.canonical_bytes()?))
    }

    pub fn seal(&mut self)
        -> Result<(), &'static str> {

        self.hash = self.calculate_hash()?;

        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockState {
    chain_id: Id,
    height: u64,
    tip: Id,
    timestamp: u64,
    ledger: QuantumLedger,
}

impl BlockState {

    pub fn experimental(
        chain_id: Id,
        checkpoint: Id,
        timestamp: u64,
        allocations: &[(Id, u64)]
    ) -> Result<Self, &'static str> {

        if checkpoint == [0; 32] ||
           timestamp == 0 {
            return Err("invalid checkpoint");
        }

        let ledger = QuantumLedger::experimental(
            chain_id, allocations
        )?;

        state_root(&ledger)?;

        Ok(Self {
            chain_id,
            height: 0,
            tip: checkpoint,
            timestamp,
            ledger,
        })
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn tip(&self) -> Id {
        self.tip
    }

    pub fn ledger(&self) -> &QuantumLedger {
        &self.ledger
    }

    fn validate_header(
        &self,
        block: &QuantumBlock,
        now: u64
    ) -> Result<(), &'static str> {

        if block.chain_id != self.chain_id {
            return Err("wrong chain");
        }

        if block.height != self.height
            .checked_add(1)
            .ok_or("height exhausted")? {
            return Err("wrong height");
        }

        if block.previous != self.tip {
            return Err("wrong previous block");
        }

        if block.timestamp <= self.timestamp {
            return Err("invalid timestamp");
        }

        if block.timestamp >
            now.saturating_add(MAX_FUTURE_SECONDS) {
            return Err("future block");
        }

        Ok(())
    }

    fn execute(
        &self,
        block: &QuantumBlock
    ) -> Result<QuantumLedger, &'static str> {

        block.canonical_bytes()?;

        let mut candidate = self.ledger.clone();

        for entry in &block.entries {
            candidate.apply(
                &entry.transaction,
                &entry.public,
                block.timestamp
            )?;
        }

        if !candidate.invariant() ||
           candidate.issued() != self.ledger.issued() {
            return Err("monetary invariant failure");
        }

        Ok(candidate)
    }

    pub fn build(
        &self,
        entries: Vec<BlockEntry>,
        timestamp: u64,
        now: u64
    ) -> Result<QuantumBlock, &'static str> {

        let mut block = QuantumBlock {
            network: NETWORK.to_vec(),
            version: VERSION,
            chain_id: self.chain_id,
            height: self.height
                .checked_add(1)
                .ok_or("height exhausted")?,
            previous: self.tip,
            timestamp,
            entries,
            state_root: [0; 32],
            hash: [0; 32],
        };

        self.validate_header(&block, now)?;

        let candidate = self.execute(&block)?;

        block.state_root = state_root(&candidate)?;

        block.seal()?;

        Ok(block)
    }

    pub fn apply(
        &mut self,
        block: &QuantumBlock,
        now: u64
    ) -> Result<(), &'static str> {

        self.validate_header(block, now)?;

        if block.calculate_hash()? != block.hash {
            return Err("block hash mismatch");
        }

        let candidate = self.execute(block)?;

        if state_root(&candidate)? != block.state_root {
            return Err("state root mismatch");
        }

        self.ledger = candidate;
        self.height = block.height;
        self.tip = block.hash;
        self.timestamp = block.timestamp;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::quantum::{
        generate_keys, key_id, HybridSecretKey
    };

    use crate::quantum_transaction::{
        Transaction, sign_transaction
    };

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const NOW: u64 = 100_000;

    struct Fixture {
        state: BlockState,
        public: HybridPublicKey,
        secret: HybridSecretKey,
    }

    fn fixture() -> Fixture {
        let (public, secret) =
            generate_keys().unwrap();

        let state = BlockState::experimental(
            CHAIN,
            CHECKPOINT,
            NOW - 1,
            &[(key_id(&public), 100)]
        ).unwrap();

        Fixture { state, public, secret }
    }

    fn entry(
        f: &Fixture,
        nonce: u64,
        amount: u64
    ) -> BlockEntry {

        let transaction = sign_transaction(
            Transaction {
                network: NETWORK.to_vec(),
                version: VERSION,
                chain_id: CHAIN,
                sender: key_id(&f.public),
                recipient: [7; 32],
                amount,
                fee: 1,
                nonce,
                valid_from: NOW,
                expires_at: NOW + 600,
            },
            &f.public,
            &f.secret
        ).unwrap();

        BlockEntry {
            transaction,
            public: f.public.clone(),
        }
    }

    fn valid(f: &Fixture) -> QuantumBlock {
        f.state.build(
            vec![entry(f, 1, 25)], NOW, NOW
        ).unwrap()
    }

    fn reject(
        state: &mut BlockState,
        block: &QuantumBlock
    ) {
        let before = state.clone();

        assert!(state.apply(block, NOW).is_err());

        assert_eq!(*state, before);
    }

    #[test]
    fn block_01_initial_state() {
        let f = fixture();
        assert_eq!(f.state.height(), 0);
        assert_eq!(f.state.tip(), CHECKPOINT);
        assert_eq!(f.state.ledger().issued(), 100);
    }

    #[test]
    fn block_02_valid_block() {
        let mut f = fixture();
        let b = valid(&f);
        f.state.apply(&b, NOW).unwrap();
        assert_eq!(f.state.height(), 1);
        assert_eq!(f.state.tip(), b.hash);
    }

    #[test]
    fn block_03_valid_balances() {
        let mut f = fixture();
        let b = valid(&f);
        f.state.apply(&b, NOW).unwrap();
        assert_eq!(
            f.state.ledger().balance(&key_id(&f.public)),
            74
        );
        assert_eq!(
            f.state.ledger().balance(&[7; 32]), 25
        );
        assert_eq!(f.state.ledger().fees(), 1);
    }

    #[test]
    fn block_04_supply_preserved() {
        let mut f = fixture();
        let b = valid(&f);
        f.state.apply(&b, NOW).unwrap();
        assert_eq!(f.state.ledger().issued(), 100);
        assert!(f.state.ledger().invariant());
    }

    #[test]
    fn block_05_wrong_hash() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.hash[0] ^= 1;
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_06_wrong_previous() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.previous = [8; 32];
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_07_wrong_height() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.height = 2;
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_08_wrong_chain() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.chain_id = [8; 32];
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_09_wrong_network() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.network = b"OTHER".to_vec();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_10_wrong_version() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.version += 1;
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_11_old_timestamp() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.timestamp = NOW - 1;
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_12_future_timestamp() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.timestamp = NOW + 121;
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_13_wrong_state_root() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.state_root[0] ^= 1;
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_14_classical_forgery() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.entries[0].transaction.authorization
            .signature.classical[0] ^= 1;
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_15_quantum_forgery() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.entries[0].transaction.authorization
            .signature.quantum[0] ^= 1;
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_16_modified_amount() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.entries[0].transaction.transaction.amount += 1;
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_17_modified_recipient() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.entries[0].transaction.transaction.recipient =
            [8; 32];
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_18_duplicate_transaction() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.entries.push(b.entries[0].clone());
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_19_double_spend() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.entries = vec![
            entry(&f, 1, 60),
            entry(&f, 2, 60)
        ];
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_20_multiple_transactions() {
        let mut f = fixture();
        let b = f.state.build(
            vec![entry(&f, 1, 20), entry(&f, 2, 30)],
            NOW, NOW
        ).unwrap();

        f.state.apply(&b, NOW).unwrap();

        assert_eq!(
            f.state.ledger().balance(&[7; 32]), 50
        );

        assert_eq!(f.state.ledger().fees(), 2);
    }

    #[test]
    fn block_21_wrong_order() {
        let mut f = fixture();
        let mut b = f.state.build(
            vec![entry(&f, 1, 20), entry(&f, 2, 30)],
            NOW, NOW
        ).unwrap();

        b.entries.reverse();
        b.seal().unwrap();

        reject(&mut f.state, &b);
    }

    #[test]
    fn block_22_replay_block() {
        let mut f = fixture();
        let b = valid(&f);
        f.state.apply(&b, NOW).unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_23_linked_blocks() {
        let mut f = fixture();
        let first = valid(&f);
        f.state.apply(&first, NOW).unwrap();

        let second = f.state.build(
            vec![entry(&f, 2, 10)],
            NOW + 1, NOW
        ).unwrap();

        assert_eq!(second.previous, first.hash);

        f.state.apply(&second, NOW).unwrap();

        assert_eq!(f.state.height(), 2);
    }

    #[test]
    fn block_24_expired_transaction() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.timestamp = NOW + 600;
        b.seal().unwrap();

        let before = f.state.clone();

        assert!(
            f.state.apply(&b, NOW + 600).is_err()
        );

        assert_eq!(f.state, before);
    }

    #[test]
    fn block_25_wrong_public_key() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.entries[0].public =
            generate_keys().unwrap().0;
        b.seal().unwrap();
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_26_transaction_limit() {
        let mut f = fixture();
        let mut b = valid(&f);
        b.entries = vec![
            b.entries[0].clone();
            MAX_TRANSACTIONS + 1
        ];
        reject(&mut f.state, &b);
    }

    #[test]
    fn block_27_empty_block() {
        let mut f = fixture();

        let b = f.state.build(
            vec![], NOW, NOW
        ).unwrap();

        f.state.apply(&b, NOW).unwrap();

        assert_eq!(f.state.height(), 1);
        assert_eq!(f.state.ledger().issued(), 100);
    }

    #[test]
    fn block_28_deterministic_state() {
        let f = fixture();
        let b = valid(&f);

        let mut a = f.state.clone();
        let mut c = f.state.clone();

        a.apply(&b, NOW).unwrap();
        c.apply(&b, NOW).unwrap();

        assert_eq!(a, c);

        assert_eq!(
            state_root(a.ledger()).unwrap(),
            b.state_root
        );
    }

    #[test]
    fn block_29_build_does_not_modify_state() {
        let f = fixture();
        let before = f.state.clone();

        let _ = valid(&f);

        assert_eq!(f.state, before);
    }

    #[test]
    fn block_30_performance() {
        let mut f = fixture();
        let b = valid(&f);

        let start = std::time::Instant::now();

        f.state.apply(&b, NOW).unwrap();

        println!(
            "Quantum block validation: {:?}",
            start.elapsed()
        );

        println!(
            "Canonical block size: {} bytes",
            b.canonical_bytes().unwrap().len()
        );

        println!("Atomic block validation: OK");
        println!("Historical funds: NOT USED");
    }
}
#[path = "quantum_block_persistence.rs"]
pub mod quantum_block_persistence;
