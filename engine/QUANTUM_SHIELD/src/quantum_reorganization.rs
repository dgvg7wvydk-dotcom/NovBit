use super::*;
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reorganization {
    pub changed: bool,
    pub old_tip: Id,
    pub new_tip: Id,
    pub common_height: u64,
    pub detached: Vec<Id>,
    pub attached: Vec<Id>,
    pub removed_transactions: Vec<Id>,
}

#[derive(Clone)]
pub(crate) struct ActiveChain {
    selector: ChainSelector,
    blocks: Vec<MinedBlock>,
    active: ValidatedBranch,
}

fn block_ids(
    blocks: &[MinedBlock],
) -> Result<Vec<Id>, &'static str> {
    blocks.iter()
        .map(|entry| entry.work.hash())
        .collect()
}

fn transaction_ids(
    blocks: &[MinedBlock],
) -> Result<BTreeSet<Id>, &'static str> {
    let mut ids = BTreeSet::new();

    for block in blocks {
        for entry in &block.block.entries {
            ids.insert(
                entry.transaction.transaction.id()?
            );
        }
    }

    Ok(ids)
}

impl ActiveChain {
    pub(crate) fn experimental(
        chain_id: Id,
        checkpoint: Id,
        timestamp: u64,
    ) -> Result<Self, &'static str> {
        let selector = ChainSelector::experimental(
            chain_id, checkpoint, timestamp
        )?;

        let active = selector.validate(
            &[], timestamp
        )?;

        Ok(Self {
            selector,
            blocks: Vec::new(),
            active,
        })
    }

    pub(crate) fn height(&self) -> u64 {
        self.active.height()
    }

    pub(crate) fn tip(&self) -> Id {
        self.active.tip()
    }

    pub(crate) fn total_work(&self) -> u128 {
        self.active.total_work()
    }

    pub(crate) fn issued(&self) -> u64 {
        self.active.issued()
    }

    pub(crate) fn balance(&self, owner: &Id) -> u64 {
        self.active.state.balance(owner)
    }

    pub(crate) fn available(
        &self,
        owner: &Id,
    ) -> Result<u64, &'static str> {
        self.active.state.settlement.available(owner)
    }

    pub(crate) fn last_nonce(
        &self,
        owner: &Id,
    ) -> u64 {
        self.active.state.settlement
            .ledger().last_nonce(owner)
    }

    pub(crate) fn invariant(&self) -> bool {
        self.active.state.invariant()
            && self.height() == self.blocks.len() as u64
    }

    pub(crate) fn consider(
        &mut self,
        challenger: &[MinedBlock],
        now: u64,
    ) -> Result<Reorganization, &'static str> {

        if !self.invariant() {
            return Err("invalid active chain");
        }

        // Independently reconstruct both branches.
        let current = self.selector.validate(
            &self.blocks, now
        )?;

        if current != self.active {
            return Err("active state mismatch");
        }

        let candidate = self.selector.validate(
            challenger, now
        )?;

        let old_tip = current.tip();

        // Same experimental selection rule as phase 7E.
        let wins =
            candidate.total_work() > current.total_work()
            || (
                candidate.total_work() == current.total_work()
                && candidate.tip() < current.tip()
            );

        if !wins {
            return Ok(Reorganization {
                changed: false,
                old_tip,
                new_tip: old_tip,
                common_height: self.height(),
                detached: Vec::new(),
                attached: Vec::new(),
                removed_transactions: Vec::new(),
            });
        }

        let old_ids = block_ids(&self.blocks)?;
        let new_ids = block_ids(challenger)?;

        let common = old_ids.iter()
            .zip(new_ids.iter())
            .take_while(|(a, b)| a == b)
            .count();

        let old_transactions = transaction_ids(
            &self.blocks[common..]
        )?;

        let new_transactions = transaction_ids(
            challenger
        )?;

        let removed_transactions = old_transactions
            .difference(&new_transactions)
            .copied()
            .collect();

        let report = Reorganization {
            changed: true,
            old_tip,
            new_tip: candidate.tip(),
            common_height: common as u64,
            detached: old_ids[common..]
                .iter().rev().copied().collect(),
            attached: new_ids[common..].to_vec(),
            removed_transactions,
        };

        // Prepare the entire replacement before commit.
        let replacement = Self {
            selector: self.selector.clone(),
            blocks: challenger.to_vec(),
            active: candidate,
        };

        if !replacement.invariant() {
            return Err("replacement invariant failure");
        }

        // Single in-memory commit.
        *self = replacement;

        Ok(report)
    }
}

#[cfg(test)]
mod reorganization_tests {
    use super::*;
    use crate::quantum::{
        generate_keys, key_id,
        HybridPublicKey, HybridSecretKey
    };
    use crate::quantum_transaction::{
        Transaction, sign_transaction
    };
    use crate::quantum_money::UNIT;
    use crate::quantum_mining::mining_header;
    use crate::quantum_pow::{search, MAX_ATTEMPTS};
    use std::sync::atomic::AtomicBool;

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const A: Id = [8; 32];
    const B: Id = [9; 32];
    const R: Id = [7; 32];
    const START: u64 = 100_000;
    const NOW: u64 = 1_000_000;

    fn fresh() -> ActiveChain {
        ActiveChain::experimental(
            CHAIN, CHECKPOINT, START
        ).unwrap()
    }

    fn timestamp(h: u64) -> u64 {
        START + h * 600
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
            &header, MAX_ATTEMPTS,
            &AtomicBool::new(false)
        ).unwrap().unwrap()
    }

    fn extend(
        blocks: &mut Vec<MinedBlock>,
        miner: Id,
        entries: Vec<BlockEntry>,
        time: u64,
    ) {
        let selector = fresh().selector;
        let mut state = selector
            .validate(blocks, NOW).unwrap().state;

        let (block, coinbase) = state.build(
            miner, entries, time
        ).unwrap();

        let work = mine(
            &block, miner, coinbase,
            state.next_bits()
        );

        state.apply(
            &block, miner, coinbase,
            &work, NOW
        ).unwrap();

        blocks.push(MinedBlock {
            block, miner, coinbase, work
        });
    }

    fn branch(
        count: u64,
        interval: u64,
        miner: Id,
    ) -> Vec<MinedBlock> {
        let mut state = fresh().selector.anchor;
        let mut blocks = Vec::new();

        for h in 1..=count {
            let time = START + h * interval;
            let (block, coinbase) = state.build(
                miner, vec![], time
            ).unwrap();

            let work = mine(
                &block, miner, coinbase,
                state.next_bits()
            );

            state.apply(
                &block, miner, coinbase,
                &work, NOW
            ).unwrap();

            blocks.push(MinedBlock {
                block, miner, coinbase, work
            });
        }

        blocks
    }

    fn funded() -> (
        Vec<MinedBlock>,
        HybridPublicKey,
        HybridSecretKey,
    ) {
        let (p, k) = generate_keys().unwrap();
        let mut state = fresh().selector.anchor;
        let mut blocks = Vec::new();

        for h in 1..=100 {
            let miner = if h == 1 {
                key_id(&p)
            } else {
                A
            };

            let (block, coinbase) = state.build(
                miner, vec![], timestamp(h)
            ).unwrap();

            let work = mine(
                &block, miner, coinbase,
                state.next_bits()
            );

            state.apply(
                &block, miner, coinbase,
                &work, NOW
            ).unwrap();

            blocks.push(MinedBlock {
                block, miner, coinbase, work
            });
        }

        (blocks, p, k)
    }

    fn tx(
        p: &HybridPublicKey,
        k: &HybridSecretKey,
        amount: u64,
        fee: u64,
        nonce: u64,
        h: u64,
    ) -> BlockEntry {
        let time = timestamp(h);

        BlockEntry {
            transaction: sign_transaction(
                Transaction {
                    network: NETWORK.to_vec(),
                    version: VERSION,
                    chain_id: CHAIN,
                    sender: key_id(p),
                    recipient: R,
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

    fn payment_fork() -> (
        Vec<MinedBlock>,
        Vec<MinedBlock>,
        Id,
        Id,
    ) {
        let (base, p, k) = funded();

        let payment = tx(
            &p, &k, 10 * UNIT,
            UNIT, 1, 101
        );

        let id = payment.transaction
            .transaction.id().unwrap();

        let mut old = base.clone();
        let mut new = base;

        extend(
            &mut old, A, vec![payment],
            timestamp(101)
        );

        extend(
            &mut new, B, vec![],
            timestamp(101)
        );

        extend(
            &mut new, B, vec![],
            timestamp(102)
        );

        (old, new, key_id(&p), id)
    }

    fn activate(blocks: &[MinedBlock]) -> ActiveChain {
        let mut chain = fresh();
        chain.consider(blocks, NOW).unwrap();
        chain
    }

    fn remine(entry: &mut MinedBlock) {
        let bits = entry.work.bits;
        entry.block.seal().unwrap();

        entry.work = mine(
            &entry.block, entry.miner,
            entry.coinbase, bits
        );
    }

    fn reject(
        chain: &mut ActiveChain,
        candidate: &[MinedBlock],
    ) {
        let before = chain.active.clone();
        let ids = block_ids(&chain.blocks).unwrap();
        let anchor = chain.selector.clone();

        assert!(chain.consider(candidate, NOW).is_err());
        assert_eq!(chain.active, before);
        assert_eq!(block_ids(&chain.blocks).unwrap(), ids);
        assert_eq!(chain.selector, anchor);
        assert!(chain.invariant());
    }

    #[test]
    fn reorg_01_initialization() {
        let chain = fresh();
        assert_eq!(chain.height(), 0);
        assert_eq!(chain.tip(), CHECKPOINT);
        assert_eq!(chain.issued(), 0);
        assert_eq!(chain.total_work(), 0);
        assert!(chain.invariant());
    }

    #[test]
    fn reorg_02_extension() {
        let old = branch(2, 600, A);
        let new = branch(3, 600, A);
        let mut chain = activate(&old);

        let r = chain.consider(&new, NOW).unwrap();

        assert!(r.changed);
        assert_eq!(r.common_height, 2);
        assert!(r.detached.is_empty());
        assert_eq!(r.attached.len(), 1);
        assert_eq!(chain.height(), 3);
    }

    #[test]
    fn reorg_03_single_detachment() {
        let old = branch(2, 600, A);
        let mut new = old[..1].to_vec();

        extend(&mut new, B, vec![], timestamp(2));
        extend(&mut new, B, vec![], timestamp(3));

        let mut chain = activate(&old);
        let r = chain.consider(&new, NOW).unwrap();

        assert!(r.changed);
        assert_eq!(r.common_height, 1);
        assert_eq!(r.detached.len(), 1);
        assert_eq!(r.attached.len(), 2);
    }

    #[test]
    fn reorg_04_multiple_detachments() {
        let old = branch(3, 600, A);
        let new = branch(4, 600, B);
        let mut chain = activate(&old);

        let r = chain.consider(&new, NOW).unwrap();

        assert_eq!(r.common_height, 0);
        assert_eq!(r.detached.len(), 3);
        assert_eq!(r.attached.len(), 4);
        assert_eq!(
            r.detached[0],
            old[2].work.hash().unwrap()
        );
    }

    #[test]
    fn reorg_05_lower_work_rejected() {
        let mut chain = activate(&branch(3, 600, A));
        let before = chain.active.clone();

        let r = chain.consider(
            &branch(2, 600, B), NOW
        ).unwrap();

        assert!(!r.changed);
        assert_eq!(chain.active, before);
    }

    #[test]
    fn reorg_06_shorter_more_work() {
        let mut chain = activate(&branch(12, 1500, A));
        assert_eq!(chain.total_work(), 2816);

        let r = chain.consider(
            &branch(11, 100, B), NOW
        ).unwrap();

        assert!(r.changed);
        assert_eq!(chain.height(), 11);
        assert_eq!(chain.total_work(), 3072);
    }

    #[test]
    fn reorg_07_deterministic_tie() {
        let a = branch(2, 600, A);
        let b = branch(2, 600, B);

        let mut x = activate(&a);
        let mut y = activate(&b);

        x.consider(&b, NOW).unwrap();
        y.consider(&a, NOW).unwrap();

        assert_eq!(x.active, y.active);
        assert_eq!(
            x.tip(),
            a[1].work.hash().unwrap()
                .min(b[1].work.hash().unwrap())
        );
    }

    #[test]
    fn reorg_08_identical_no_change() {
        let blocks = branch(3, 600, A);
        let mut chain = activate(&blocks);

        let r = chain.consider(&blocks, NOW).unwrap();

        assert!(!r.changed);
        assert_eq!(r.old_tip, r.new_tip);
        assert!(r.detached.is_empty());
        assert!(r.attached.is_empty());
    }

    #[test]
    fn reorg_09_restore_sender_balance() {
        let (old, new, owner, _) = payment_fork();
        let mut chain = activate(&old);

        assert_eq!(chain.balance(&owner), 39 * UNIT);

        chain.consider(&new, NOW).unwrap();

        assert_eq!(chain.balance(&owner), 50 * UNIT);
        assert_eq!(chain.balance(&R), 0);
    }

    #[test]
    fn reorg_10_remove_old_rewards() {
        let mut chain = activate(&branch(3, 600, A));
        assert_eq!(chain.balance(&A), 150 * UNIT);

        chain.consider(
            &branch(4, 600, B), NOW
        ).unwrap();

        assert_eq!(chain.balance(&A), 0);
    }

    #[test]
    fn reorg_11_credit_new_rewards() {
        let mut chain = activate(&branch(2, 600, A));

        chain.consider(
            &branch(3, 600, B), NOW
        ).unwrap();

        assert_eq!(chain.balance(&B), 150 * UNIT);
        assert_eq!(chain.issued(), 150 * UNIT);
    }

    #[test]
    fn reorg_12_reverse_fees() {
        let (old, new, _, _) = payment_fork();
        let mut chain = activate(&old);

        assert_eq!(chain.balance(&A), 5001 * UNIT);

        chain.consider(&new, NOW).unwrap();

        assert_eq!(chain.balance(&A), 4950 * UNIT);
        assert_eq!(chain.balance(&B), 100 * UNIT);
        assert_eq!(chain.issued(), 5100 * UNIT);
    }

    #[test]
    fn reorg_13_immature_rewards() {
        let mut chain = activate(&branch(2, 600, A));

        chain.consider(
            &branch(3, 600, B), NOW
        ).unwrap();

        assert_eq!(chain.available(&A), Ok(0));
        assert_eq!(chain.available(&B), Ok(0));
        assert_eq!(chain.balance(&B), 150 * UNIT);
    }

    #[test]
    fn reorg_14_maturity_recalculated() {
        let old = branch(101, 600, A);
        let new = branch(102, 600, B);
        let mut chain = activate(&old);

        assert_eq!(chain.available(&A), Ok(50 * UNIT));

        chain.consider(&new, NOW).unwrap();

        assert_eq!(chain.available(&A), Ok(0));
        assert_eq!(chain.available(&B), Ok(100 * UNIT));
    }

    #[test]
    fn reorg_15_nonce_restored() {
        let (old, new, owner, _) = payment_fork();
        let mut chain = activate(&old);

        assert_eq!(chain.last_nonce(&owner), 1);

        chain.consider(&new, NOW).unwrap();

        assert_eq!(chain.last_nonce(&owner), 0);
    }

    #[test]
    fn reorg_16_conservation() {
        let (old, new, owner, _) = payment_fork();
        let mut chain = activate(&old);

        chain.consider(&new, NOW).unwrap();

        let total = chain.balance(&owner)
            + chain.balance(&A)
            + chain.balance(&B)
            + chain.balance(&R);

        assert_eq!(total, chain.issued());
        assert!(chain.invariant());
    }

    #[test]
    fn reorg_17_double_spend_rejected() {
        let (base, p, k) = funded();
        let mut candidate = base.clone();

        let a = tx(&p, &k, 30 * UNIT, 0, 1, 101);
        let b = tx(&p, &k, 30 * UNIT, 0, 2, 101);

        extend(
            &mut candidate, B, vec![a],
            timestamp(101)
        );

        let last = candidate.last_mut().unwrap();
        last.block.entries.push(b);
        remine(last);

        reject(&mut activate(&base), &candidate);
    }

    #[test]
    fn reorg_18_replay_rejected() {
        let (base, p, k) = funded();
        let mut candidate = base.clone();

        let payment = tx(&p, &k, UNIT, 0, 1, 101);

        extend(
            &mut candidate, B,
            vec![payment.clone()], timestamp(101)
        );

        extend(
            &mut candidate, B,
            vec![], timestamp(102)
        );

        let last = candidate.last_mut().unwrap();
        last.block.entries.push(payment);
        remine(last);

        reject(&mut activate(&base), &candidate);
    }

    #[test]
    fn reorg_19_classical_forgery() {
        let (base, p, k) = funded();
        let mut candidate = base.clone();

        extend(
            &mut candidate, B,
            vec![tx(&p, &k, UNIT, 0, 1, 101)],
            timestamp(101)
        );

        let last = candidate.last_mut().unwrap();

        last.block.entries[0].transaction
            .authorization.signature.classical[0] ^= 1;

        remine(last);
        reject(&mut activate(&base), &candidate);
    }

    #[test]
    fn reorg_20_quantum_forgery() {
        let (base, p, k) = funded();
        let mut candidate = base.clone();

        extend(
            &mut candidate, B,
            vec![tx(&p, &k, UNIT, 0, 1, 101)],
            timestamp(101)
        );

        let last = candidate.last_mut().unwrap();

        last.block.entries[0].transaction
            .authorization.signature.quantum[0] ^= 1;

        remine(last);
        reject(&mut activate(&base), &candidate);
    }

    #[test]
    fn reorg_21_fraudulent_reward() {
        let mut candidate = branch(3, 600, B);
        let last = candidate.last_mut().unwrap();

        last.coinbase += 1;
        remine(last);

        reject(
            &mut activate(&branch(2, 600, A)),
            &candidate
        );
    }

    #[test]
    fn reorg_22_false_work() {
        let mut candidate = branch(3, 600, B);
        candidate[2].work.block_id[0] ^= 1;

        reject(
            &mut activate(&branch(2, 600, A)),
            &candidate
        );
    }

    #[test]
    fn reorg_23_invalid_root() {
        let mut candidate = branch(3, 600, B);
        candidate[2].block.state_root[0] ^= 1;
        remine(&mut candidate[2]);

        reject(
            &mut activate(&branch(2, 600, A)),
            &candidate
        );
    }

    #[test]
    fn reorg_24_foreign_chain() {
        let mut candidate = branch(3, 600, B);
        candidate[0].block.chain_id = [77; 32];
        remine(&mut candidate[0]);

        reject(
            &mut activate(&branch(2, 600, A)),
            &candidate
        );
    }

    #[test]
    fn reorg_25_invalid_time_atomic() {
        let blocks = branch(2, 600, A);
        let mut chain = activate(&blocks);
        let before = chain.active.clone();

        assert!(chain.consider(&blocks, 0).is_err());
        assert_eq!(chain.active, before);
        assert_eq!(chain.blocks.len(), 2);
    }

    #[test]
    fn reorg_26_invalid_final_block_atomic() {
        let mut candidate = branch(10, 600, B);
        candidate[9].block.state_root[0] ^= 1;
        remine(&mut candidate[9]);

        let mut chain = activate(&branch(3, 600, A));

        reject(&mut chain, &candidate);

        assert_eq!(chain.height(), 3);
        assert_eq!(chain.balance(&A), 150 * UNIT);
        assert_eq!(chain.balance(&B), 0);
    }

    #[test]
    fn reorg_27_removed_payment_identified() {
        let (old, new, _, id) = payment_fork();
        let mut chain = activate(&old);

        let r = chain.consider(&new, NOW).unwrap();

        assert!(r.changed);
        assert_eq!(r.removed_transactions, vec![id]);
    }

    #[test]
    fn reorg_28_retained_payment_not_removed() {
        let (base, p, k) = funded();

        let payment = tx(&p, &k, UNIT, 0, 1, 101);

        let mut old = base.clone();
        let mut new = base;

        extend(
            &mut old, A,
            vec![payment.clone()], timestamp(101)
        );

        extend(
            &mut new, B,
            vec![payment], timestamp(101)
        );

        extend(
            &mut new, B, vec![], timestamp(102)
        );

        let mut chain = activate(&old);
        let r = chain.consider(&new, NOW).unwrap();

        assert!(r.changed);
        assert!(r.removed_transactions.is_empty());
        assert_eq!(chain.balance(&R), UNIT);
    }

    #[test]
    fn reorg_29_successive_reorganizations() {
        let mut chain = activate(&branch(2, 600, A));

        chain.consider(
            &branch(3, 600, B), NOW
        ).unwrap();

        chain.consider(
            &branch(4, 600, A), NOW
        ).unwrap();

        assert_eq!(chain.height(), 4);
        assert_eq!(chain.balance(&A), 200 * UNIT);
        assert_eq!(chain.balance(&B), 0);
        assert!(chain.invariant());
    }

    #[test]
    fn reorg_30_deterministic_final_state() {
        let (old, new, _, _) = payment_fork();

        let mut x = activate(&old);
        x.consider(&new, NOW).unwrap();

        let y = activate(&new);

        assert_eq!(x.active, y.active);
        assert_eq!(x.tip(), y.tip());
        assert_eq!(x.total_work(), y.total_work());
        assert_eq!(x.issued(), y.issued());
        assert_eq!(
            block_ids(&x.blocks).unwrap(),
            block_ids(&y.blocks).unwrap()
        );
        assert!(x.invariant());
    }
}


#[path = "quantum_consensus_persistence.rs"]
pub(crate) mod quantum_consensus_persistence;
