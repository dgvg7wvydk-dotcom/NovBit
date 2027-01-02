use super::MatureSettlement;
use sha2::{Digest, Sha256};

use crate::quantum_block::{
    QuantumBlock, BlockEntry, state_root
};

use crate::quantum_replay::{
    Id, NETWORK, VERSION
};

use crate::quantum_mining_chain::MiningChain;
use crate::quantum_pow::WorkHeader;
use crate::quantum_money::allowed_coinbase;

fn settlement_root(
    state: &MatureSettlement
) -> Result<Id, &'static str> {

    if !state.invariant() {
        return Err("invalid settlement");
    }

    let mut hash = Sha256::new();

    hash.update(b"NOVBIT-QUANTUM-SETTLEMENT-ROOT-V1");
    hash.update(state_root(state.ledger())?);
    hash.update(state.height().to_le_bytes());
    hash.update(state.issued().to_le_bytes());
    hash.update((state.locks.len() as u64).to_le_bytes());

    for (height, (owner, amount)) in &state.locks {
        hash.update(height.to_le_bytes());
        hash.update(owner);
        hash.update(amount.to_le_bytes());
    }

    Ok(hash.finalize().into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IntegratedConsensus {
    chain_id: Id,
    mining: MiningChain,
    settlement: MatureSettlement,
}

impl IntegratedConsensus {

    pub(crate) fn experimental(
        chain_id: Id,
        checkpoint: Id,
        timestamp: u64,
    ) -> Result<Self, &'static str> {

        Ok(Self {
            chain_id,
            mining: MiningChain::experimental(
                chain_id, checkpoint, timestamp
            )?,
            settlement:
                MatureSettlement::experimental(chain_id)?,
        })
    }

    pub(crate) fn height(&self) -> u64 {
        self.mining.height()
    }

    pub(crate) fn tip(&self) -> Id {
        self.mining.tip()
    }

    pub(crate) fn next_bits(&self) -> u32 {
        self.mining.next_bits()
    }

    pub(crate) fn issued(&self) -> u64 {
        self.settlement.issued()
    }

    pub(crate) fn balance(&self, owner: &Id) -> u64 {
        self.settlement.ledger().balance(owner)
    }

    pub(crate) fn invariant(&self) -> bool {
        self.height() == self.settlement.height()
            && self.settlement.invariant()
    }

    pub(crate) fn build(
        &self,
        miner: Id,
        entries: Vec<BlockEntry>,
        timestamp: u64,
    ) -> Result<(QuantumBlock, u64), &'static str> {

        if !self.invariant() {
            return Err("invalid consensus state");
        }

        if entries.len() >
            crate::quantum_block::MAX_TRANSACTIONS {
            return Err("too many transactions");
        }

        let height = self.height()
            .checked_add(1)
            .ok_or("height overflow")?;

        let fees = entries.iter().try_fold(
            0u64,
            |sum, entry| {
                sum.checked_add(
                    entry.transaction.transaction.fee
                ).ok_or("fee overflow")
            }
        )?;

        let coinbase = allowed_coinbase(height, fees)?;

        let mut candidate = self.settlement.clone();

        // Declared fees are accepted only if settlement
        // independently verifies every transaction.
        candidate.settle(
            height, miner, &entries,
            timestamp, coinbase
        )?;

        let mut block = QuantumBlock {
            network: NETWORK.to_vec(),
            version: VERSION,
            chain_id: self.chain_id,
            height,
            previous: self.tip(),
            timestamp,
            entries,
            state_root: settlement_root(&candidate)?,
            hash: [0; 32],
        };

        block.seal()?;

        Ok((block, coinbase))
    }

    pub(crate) fn apply(
        &mut self,
        block: &QuantumBlock,
        miner: Id,
        coinbase: u64,
        work: &WorkHeader,
        now: u64,
    ) -> Result<(), &'static str> {

        if !self.invariant() {
            return Err("invalid consensus state");
        }

        let mut candidate = self.clone();

        // Verify proof of work before signature checks.
        candidate.mining.accept_work(
            block, &miner, coinbase, work, now
        )?;

        candidate.settlement.settle(
            block.height,
            miner,
            &block.entries,
            block.timestamp,
            coinbase,
        )?;

        if settlement_root(&candidate.settlement)?
            != block.state_root {
            return Err("invalid settlement root");
        }

        if !candidate.invariant() {
            return Err("final consensus invariant failure");
        }

        *self = candidate;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::quantum::{
        generate_keys, key_id,
        HybridPublicKey, HybridSecretKey
    };
    use crate::quantum_transaction::{
        Transaction, sign_transaction
    };
    use crate::quantum_money::{reward, UNIT};
    use crate::quantum_mining::mining_header;
    use crate::quantum_pow::{search, MAX_ATTEMPTS};
    use std::sync::atomic::AtomicBool;

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const MINER: Id = [8; 32];
    const RECIPIENT: Id = [7; 32];
    const START: u64 = 100_000;

    fn fresh() -> IntegratedConsensus {
        IntegratedConsensus::experimental(
            CHAIN, CHECKPOINT, START
        ).unwrap()
    }

    fn timestamp(height: u64) -> u64 {
        START + height * 600
    }

    fn mine(
        s: &IntegratedConsensus,
        b: &QuantumBlock,
        miner: Id,
        coinbase: u64,
    ) -> WorkHeader {

        let header = mining_header(
            b, &miner, coinbase, s.next_bits()
        ).unwrap();

        search(
            &header,
            MAX_ATTEMPTS,
            &AtomicBool::new(false),
        ).unwrap().unwrap()
    }

    fn append(
        s: &mut IntegratedConsensus,
        miner: Id,
        entries: Vec<BlockEntry>,
    ) {

        let time = timestamp(s.height() + 1);

        let (b, c) = s.build(
            miner, entries, time
        ).unwrap();

        let w = mine(s, &b, miner, c);

        s.apply(&b, miner, c, &w, time).unwrap();
    }

    fn funded(end: u64) -> (
        IntegratedConsensus,
        HybridPublicKey,
        HybridSecretKey
    ) {

        let (p, k) = generate_keys().unwrap();
        let mut s = fresh();

        append(&mut s, key_id(&p), vec![]);

        while s.height() < end {
            append(&mut s, MINER, vec![]);
        }

        (s, p, k)
    }

    fn entry(
        p: &HybridPublicKey,
        k: &HybridSecretKey,
        amount: u64,
        fee: u64,
        nonce: u64,
        time: u64,
    ) -> BlockEntry {

        BlockEntry {
            transaction: sign_transaction(
                Transaction {
                    network: NETWORK.to_vec(),
                    version: VERSION,
                    chain_id: CHAIN,
                    sender: key_id(p),
                    recipient: RECIPIENT,
                    amount,
                    fee,
                    nonce,
                    valid_from: time - 1,
                    expires_at: time + 600,
                },
                p, k
            ).unwrap(),
            public: p.clone(),
        }
    }

    fn reject(
        s: &mut IntegratedConsensus,
        b: &QuantumBlock,
        miner: Id,
        c: u64,
    ) {

        let before = s.clone();
        let w = mine(s, b, miner, c);

        assert!(s.apply(
            b, miner, c, &w, b.timestamp
        ).is_err());

        assert_eq!(*s, before);
    }

    #[test]
    fn consensus_01_valid_reward() {

        let mut s = fresh();
        append(&mut s, MINER, vec![]);

        assert_eq!(s.height(), 1);
        assert_eq!(s.issued(), 50 * UNIT);
        assert_eq!(s.balance(&MINER), 50 * UNIT);
        assert_eq!(
            s.settlement.available(&MINER), Ok(0)
        );
    }

    #[test]
    fn consensus_02_monetary_conservation() {

        let mut s = fresh();

        for _ in 0..20 {
            append(&mut s, MINER, vec![]);
        }

        assert_eq!(s.issued(), 1000 * UNIT);
        assert_eq!(
            s.settlement.ledger().total(),
            Ok(s.issued())
        );
        assert!(s.invariant());
    }

    #[test]
    fn consensus_03_excessive_reward() {

        let mut s = fresh();

        let (b, c) = s.build(
            MINER, vec![], timestamp(1)
        ).unwrap();

        reject(&mut s, &b, MINER, c + 1);
    }

    #[test]
    fn consensus_04_verified_fees() {

        let (mut s, p, k) = funded(100);

        let tx = entry(
            &p, &k, 10 * UNIT, UNIT,
            1, timestamp(101)
        );

        append(&mut s, MINER, vec![tx]);

        assert_eq!(s.balance(&RECIPIENT), 10 * UNIT);
        assert_eq!(s.balance(&key_id(&p)), 39 * UNIT);
        assert_eq!(s.balance(&MINER), 5001 * UNIT);
        assert_eq!(s.issued(), 5050 * UNIT);
        assert_eq!(s.settlement.ledger().fees(), 0);
    }

    #[test]
    fn consensus_05_fictitious_fees() {

        let mut s = fresh();

        let (b, c) = s.build(
            MINER, vec![], timestamp(1)
        ).unwrap();

        reject(&mut s, &b, MINER, c + UNIT);
    }

    #[test]
    fn consensus_06_immature_reward() {

        let (mut s, p, k) = funded(1);

        let tx = entry(
            &p, &k, UNIT, 0,
            1, timestamp(2)
        );

        let (mut b, c) = s.build(
            MINER, vec![], timestamp(2)
        ).unwrap();

        b.entries.push(tx);
        b.seal().unwrap();

        reject(&mut s, &b, MINER, c);
    }

    #[test]
    fn consensus_07_hybrid_signatures() {

        let (mut s, p, k) = funded(100);

        let tx = entry(
            &p, &k, UNIT, 0,
            1, timestamp(101)
        );

        let (b, c) = s.build(
            MINER, vec![tx], timestamp(101)
        ).unwrap();

        let mut classical = b.clone();

        classical.entries[0].transaction
            .authorization.signature.classical[0] ^= 1;

        classical.seal().unwrap();

        reject(&mut s, &classical, MINER, c);

        let mut quantum = b.clone();

        quantum.entries[0].transaction
            .authorization.signature.quantum[0] ^= 1;

        quantum.seal().unwrap();

        reject(&mut s, &quantum, MINER, c);

        let w = mine(&s, &b, MINER, c);

        s.apply(
            &b, MINER, c, &w, b.timestamp
        ).unwrap();

        assert_eq!(s.balance(&RECIPIENT), UNIT);
    }

    #[test]
    fn consensus_08_double_spend() {

        let (mut s, p, k) = funded(100);

        let a = entry(
            &p, &k, 30 * UNIT, 0,
            1, timestamp(101)
        );

        let b = entry(
            &p, &k, 30 * UNIT, 0,
            2, timestamp(101)
        );

        let (mut block, c) = s.build(
            MINER, vec![a], timestamp(101)
        ).unwrap();

        block.entries.push(b);
        block.seal().unwrap();

        reject(&mut s, &block, MINER, c);
    }

    #[test]
    fn consensus_09_invalid_state_root() {

        let mut s = fresh();

        let (mut b, c) = s.build(
            MINER, vec![], timestamp(1)
        ).unwrap();

        b.state_root[0] ^= 1;
        b.seal().unwrap();

        reject(&mut s, &b, MINER, c);
    }

    #[test]
    fn consensus_10_atomic_rollback() {

        let mut s = fresh();

        let (b, c) = s.build(
            MINER, vec![], timestamp(1)
        ).unwrap();

        let mut invalid = b.clone();
        invalid.state_root[0] ^= 1;
        invalid.seal().unwrap();

        reject(&mut s, &invalid, MINER, c);

        let w = mine(&s, &b, MINER, c);

        s.apply(
            &b, MINER, c, &w, b.timestamp
        ).unwrap();

        assert_eq!(s.height(), 1);
        assert_eq!(s.issued(), reward(1));
        assert_eq!(s.tip(), w.hash().unwrap());
        assert_eq!(s.mining.total_work(), 256);
        assert!(s.invariant());
    }
}

#[cfg(test)]
mod adversarial_tests {

    use super::*;
    use crate::quantum_mining::mining_header;
    use crate::quantum_pow::{
        search, MAX_ATTEMPTS
    };
    use crate::quantum_money::UNIT;
    use std::sync::atomic::AtomicBool;

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const MINER: Id = [8; 32];
    const OTHER: Id = [9; 32];
    const START: u64 = 100_000;

    fn fresh() -> IntegratedConsensus {
        IntegratedConsensus::experimental(
            CHAIN, CHECKPOINT, START
        ).unwrap()
    }

    fn mine(
        block: &QuantumBlock,
        miner: Id,
        coinbase: u64,
        bits: u32,
    ) -> WorkHeader {

        let header = mining_header(
            block, &miner, coinbase, bits
        ).unwrap();

        search(
            &header,
            MAX_ATTEMPTS,
            &AtomicBool::new(false),
        ).unwrap().unwrap()
    }

    fn candidate(
        state: &IntegratedConsensus,
        timestamp: u64,
    ) -> (QuantumBlock, u64, WorkHeader) {

        let (block, coinbase) = state.build(
            MINER, vec![], timestamp
        ).unwrap();

        let work = mine(
            &block, MINER, coinbase,
            state.next_bits()
        );

        (block, coinbase, work)
    }

    fn reject(
        state: &mut IntegratedConsensus,
        block: &QuantumBlock,
        miner: Id,
        coinbase: u64,
        work: &WorkHeader,
        now: u64,
    ) {

        let before = state.clone();

        assert!(state.apply(
            block, miner, coinbase, work, now
        ).is_err());

        assert_eq!(*state, before);
        assert!(state.invariant());
    }

    #[test]
    fn adversarial_01_reward_redirect() {

        let mut s = fresh();
        let (b, c, w) = candidate(&s, START + 600);

        reject(
            &mut s, &b, OTHER, c,
            &w, b.timestamp
        );
    }

    #[test]
    fn adversarial_02_reward_inflation() {

        let mut s = fresh();
        let (b, c, w) = candidate(&s, START + 600);

        reject(
            &mut s, &b, MINER, c + UNIT,
            &w, b.timestamp
        );
    }

    #[test]
    fn adversarial_03_reused_work() {

        let mut s = fresh();

        let (a, c, w) = candidate(&s, START + 600);

        s.apply(
            &a, MINER, c, &w, a.timestamp
        ).unwrap();

        let (b, c2) = s.build(
            MINER, vec![], START + 1200
        ).unwrap();

        reject(
            &mut s, &b, MINER, c2,
            &w, b.timestamp
        );
    }

    #[test]
    fn adversarial_04_wrong_parent_with_valid_work() {

        let mut s = fresh();

        let (mut b, c) = s.build(
            MINER, vec![], START + 600
        ).unwrap();

        b.previous = [55; 32];
        b.seal().unwrap();

        let w = mine(
            &b, MINER, c, s.next_bits()
        );

        reject(
            &mut s, &b, MINER, c,
            &w, b.timestamp
        );
    }

    #[test]
    fn adversarial_05_skipped_height() {

        let mut s = fresh();

        let (mut b, c) = s.build(
            MINER, vec![], START + 600
        ).unwrap();

        b.height = 2;
        b.seal().unwrap();

        let w = mine(
            &b, MINER, c, s.next_bits()
        );

        reject(
            &mut s, &b, MINER, c,
            &w, b.timestamp
        );
    }

    #[test]
    fn adversarial_06_future_block() {

        let mut s = fresh();
        let (b, c, w) = candidate(&s, START + 600);

        reject(
            &mut s, &b, MINER, c,
            &w, START
        );
    }

    #[test]
    fn adversarial_07_difficulty_downgrade() {

        let mut s = fresh();

        let (b, c) = s.build(
            MINER, vec![], START + 600
        ).unwrap();

        let w = mine(
            &b, MINER, c, s.next_bits() - 1
        );

        reject(
            &mut s, &b, MINER, c,
            &w, b.timestamp
        );
    }

    #[test]
    fn adversarial_08_foreign_chain() {

        let mut s = fresh();

        let (mut b, c) = s.build(
            MINER, vec![], START + 600
        ).unwrap();

        b.chain_id = [77; 32];
        b.seal().unwrap();

        let w = mine(
            &b, MINER, c, s.next_bits()
        );

        reject(
            &mut s, &b, MINER, c,
            &w, b.timestamp
        );
    }

    #[test]
    fn adversarial_09_forged_block_hash() {

        let mut s = fresh();
        let (mut b, c, w) =
            candidate(&s, START + 600);

        b.hash[0] ^= 1;

        reject(
            &mut s, &b, MINER, c,
            &w, b.timestamp
        );
    }

    #[test]
    fn adversarial_10_recovery_after_invalid_blocks() {

        let mut s = fresh();

        let (b, c, w) = candidate(&s, START + 600);

        for _ in 0..10 {

            reject(
                &mut s, &b, OTHER, c,
                &w, b.timestamp
            );

            reject(
                &mut s, &b, MINER, c + 1,
                &w, b.timestamp
            );
        }

        assert_eq!(s.height(), 0);
        assert_eq!(s.issued(), 0);
        assert_eq!(s.mining.total_work(), 0);

        s.apply(
            &b, MINER, c, &w, b.timestamp
        ).unwrap();

        assert_eq!(s.height(), 1);
        assert_eq!(s.issued(), 50 * UNIT);
        assert_eq!(s.balance(&MINER), 50 * UNIT);
        assert_eq!(s.mining.total_work(), 256);
        assert_eq!(s.tip(), w.hash().unwrap());
        assert!(s.invariant());
    }
}

#[path = "quantum_selection.rs"]
pub(crate) mod quantum_selection;
