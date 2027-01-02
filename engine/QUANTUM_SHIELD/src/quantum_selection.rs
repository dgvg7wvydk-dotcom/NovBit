use super::*;

pub(crate) const MAX_BRANCH_BLOCKS: usize = 2048;

#[derive(Clone)]
pub(crate) struct MinedBlock {
    pub block: QuantumBlock,
    pub miner: Id,
    pub coinbase: u64,
    pub work: WorkHeader,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedBranch {
    state: IntegratedConsensus,
}

impl ValidatedBranch {

    pub(crate) fn height(&self) -> u64 {
        self.state.height()
    }

    pub(crate) fn tip(&self) -> Id {
        self.state.tip()
    }

    pub(crate) fn total_work(&self) -> u128 {
        self.state.mining.total_work()
    }

    pub(crate) fn issued(&self) -> u64 {
        self.state.issued()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainSelector {
    anchor: IntegratedConsensus,
}

impl ChainSelector {

    pub(crate) fn experimental(
        chain_id: Id,
        checkpoint: Id,
        timestamp: u64,
    ) -> Result<Self, &'static str> {

        Ok(Self {
            anchor: IntegratedConsensus::experimental(
                chain_id, checkpoint, timestamp
            )?,
        })
    }

    pub(crate) fn validate(
        &self,
        blocks: &[MinedBlock],
        now: u64,
    ) -> Result<ValidatedBranch, &'static str> {

        if now == 0 {
            return Err("invalid reference time");
        }

        if blocks.len() > MAX_BRANCH_BLOCKS {
            return Err("branch too large");
        }

        let mut state = self.anchor.clone();

        for entry in blocks {

            state.apply(
                &entry.block,
                entry.miner,
                entry.coinbase,
                &entry.work,
                now,
            )?;
        }

        if !state.invariant() {
            return Err("invalid final state");
        }

        Ok(ValidatedBranch { state })
    }

    pub(crate) fn select(
        &self,
        current: &[MinedBlock],
        challenger: &[MinedBlock],
        now: u64,
    ) -> Result<ValidatedBranch, &'static str> {

        let a = self.validate(current, now)?;
        let b = self.validate(challenger, now)?;

        if b.total_work() > a.total_work() {
            return Ok(b);
        }

        if b.total_work() < a.total_work() {
            return Ok(a);
        }

        // Experimental deterministic tie-break.
        // Never compare unvalidated work claims.
        if b.tip() < a.tip() {
            return Ok(b);
        }

        Ok(a)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::quantum_mining::mining_header;
    use crate::quantum_pow::{search, MAX_ATTEMPTS};
    use crate::quantum_money::UNIT;
    use std::sync::atomic::AtomicBool;

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const MINER: Id = [8; 32];
    const OTHER: Id = [9; 32];
    const START: u64 = 100_000;
    const NOW: u64 = 1_000_000;

    fn selector() -> ChainSelector {
        ChainSelector::experimental(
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

    fn branch(
        count: u64,
        interval: u64,
        miner: Id,
    ) -> Vec<MinedBlock> {

        let mut state = selector().anchor;
        let mut blocks = Vec::new();

        for h in 1..=count {

            let timestamp = START + h * interval;

            let (block, coinbase) = state.build(
                miner, vec![], timestamp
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
                block,
                miner,
                coinbase,
                work,
            });
        }

        blocks
    }

    fn remine(entry: &mut MinedBlock, bits: u32) {

        entry.block.seal().unwrap();

        entry.work = mine(
            &entry.block,
            entry.miner,
            entry.coinbase,
            bits
        );
    }

    #[test]
    fn selection_01_initialization() {

        let s = selector();

        assert_eq!(s.anchor.height(), 0);
        assert_eq!(s.anchor.tip(), CHECKPOINT);

        assert!(ChainSelector::experimental(
            [0; 32], CHECKPOINT, START
        ).is_err());
    }

    #[test]
    fn selection_02_empty_branch() {

        let v = selector().validate(
            &[], NOW
        ).unwrap();

        assert_eq!(v.height(), 0);
        assert_eq!(v.total_work(), 0);
        assert_eq!(v.issued(), 0);
    }

    #[test]
    fn selection_03_valid_branch() {

        let a = branch(3, 600, MINER);

        let v = selector().validate(
            &a, NOW
        ).unwrap();

        assert_eq!(v.height(), 3);
        assert_eq!(v.total_work(), 768);
        assert_eq!(v.tip(), a[2].work.hash().unwrap());
    }

    #[test]
    fn selection_04_longer_branch() {

        let a = branch(2, 600, MINER);
        let b = branch(3, 600, OTHER);

        let v = selector().select(
            &a, &b, NOW
        ).unwrap();

        assert_eq!(v.height(), 3);
    }

    #[test]
    fn selection_05_shorter_branch_rejected() {

        let a = branch(3, 600, MINER);
        let b = branch(2, 600, OTHER);

        let v = selector().select(
            &a, &b, NOW
        ).unwrap();

        assert_eq!(v.height(), 3);
        assert_eq!(v.tip(), a[2].work.hash().unwrap());
    }

    #[test]
    fn selection_06_shorter_but_more_work() {

        let slow = branch(12, 1500, MINER);
        let fast = branch(11, 100, OTHER);

        let s = selector();

        assert_eq!(
            s.validate(&slow, NOW).unwrap().total_work(),
            2816
        );

        assert_eq!(
            s.validate(&fast, NOW).unwrap().total_work(),
            3072
        );

        let v = s.select(
            &slow, &fast, NOW
        ).unwrap();

        assert_eq!(v.height(), 11);
        assert_eq!(v.total_work(), 3072);
    }

    #[test]
    fn selection_07_lower_work_rejected() {

        let fast = branch(11, 100, MINER);
        let slow = branch(12, 1500, OTHER);

        let v = selector().select(
            &fast, &slow, NOW
        ).unwrap();

        assert_eq!(v.height(), 11);
        assert_eq!(v.total_work(), 3072);
    }

    #[test]
    fn selection_08_equal_work() {

        let a = branch(2, 600, MINER);
        let b = branch(2, 600, OTHER);

        let v = selector().select(
            &a, &b, NOW
        ).unwrap();

        assert_eq!(v.total_work(), 512);

        let expected = a[1].work.hash().unwrap()
            .min(b[1].work.hash().unwrap());

        assert_eq!(v.tip(), expected);
    }

    #[test]
    fn selection_09_deterministic_order() {

        let a = branch(2, 600, MINER);
        let b = branch(2, 600, OTHER);

        let s = selector();

        assert_eq!(
            s.select(&a, &b, NOW).unwrap(),
            s.select(&b, &a, NOW).unwrap()
        );
    }

    #[test]
    fn selection_10_invalid_state_root() {

        let a = branch(1, 600, MINER);
        let mut b = branch(3, 600, OTHER);

        b[2].block.state_root[0] ^= 1;

        remine(&mut b[2], 8);

        assert!(selector().select(
            &a, &b, NOW
        ).is_err());
    }

    #[test]
    fn selection_11_excessive_reward() {

        let mut a = branch(1, 600, MINER);

        a[0].coinbase += UNIT;

        remine(&mut a[0], 8);

        assert!(selector().validate(
            &a, NOW
        ).is_err());
    }

    #[test]
    fn selection_12_false_difficulty() {

        let mut a = branch(1, 600, MINER);

        remine(&mut a[0], 7);

        assert!(selector().validate(
            &a, NOW
        ).is_err());
    }

    #[test]
    fn selection_13_foreign_chain() {

        let mut a = branch(1, 600, MINER);

        a[0].block.chain_id = [77; 32];

        remine(&mut a[0], 8);

        assert!(selector().validate(
            &a, NOW
        ).is_err());
    }

    #[test]
    fn selection_14_wrong_parent() {

        let mut a = branch(1, 600, MINER);

        a[0].block.previous = [55; 32];

        remine(&mut a[0], 8);

        assert!(selector().validate(
            &a, NOW
        ).is_err());
    }

    #[test]
    fn selection_15_replayed_block() {

        let mut a = branch(1, 600, MINER);

        let duplicate = a[0].clone();

        a.push(duplicate);

        assert!(selector().validate(
            &a, NOW
        ).is_err());
    }

    #[test]
    fn selection_16_forged_hash() {

        let mut a = branch(1, 600, MINER);

        a[0].block.hash[0] ^= 1;

        assert!(selector().validate(
            &a, NOW
        ).is_err());
    }

    #[test]
    fn selection_17_future_timestamp() {

        let a = branch(1, 600, MINER);

        assert!(selector().validate(
            &a, START
        ).is_err());

        assert!(selector().validate(
            &[], 0
        ).is_err());
    }

    #[test]
    fn selection_18_redirected_reward() {

        let mut a = branch(1, 600, MINER);

        a[0].miner = OTHER;

        assert!(selector().validate(
            &a, NOW
        ).is_err());
    }

    #[test]
    fn selection_19_monetary_conservation() {

        let a = branch(12, 1500, MINER);
        let b = branch(11, 100, OTHER);

        let v = selector().select(
            &a, &b, NOW
        ).unwrap();

        assert_eq!(v.issued(), 550 * UNIT);
        assert_eq!(v.state.balance(&OTHER), 550 * UNIT);
        assert_eq!(v.state.balance(&MINER), 0);
        assert!(v.state.invariant());
    }

    #[test]
    fn selection_20_anchor_unchanged() {

        let s = selector();
        let before = s.clone();

        let a = branch(2, 600, MINER);
        let mut b = branch(3, 600, OTHER);

        b[2].coinbase += 1;

        assert!(s.select(
            &a, &b, NOW
        ).is_err());

        assert_eq!(s, before);

        let oversized = vec![
            a[0].clone();
            MAX_BRANCH_BLOCKS + 1
        ];

        assert!(s.validate(
            &oversized, NOW
        ).is_err());

        assert_eq!(s, before);

        assert_eq!(
            s.validate(&a, NOW).unwrap().height(),
            2
        );
    }
}


#[path = "quantum_reorganization.rs"]
pub(crate) mod quantum_reorganization;
