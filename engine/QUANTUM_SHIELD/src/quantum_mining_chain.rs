use crate::quantum_block::QuantumBlock;
use crate::quantum_replay::Id;
use crate::quantum_difficulty::DifficultyState;
use crate::quantum_pow::WorkHeader;
use crate::quantum_mining::verify_binding;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningChain {
    chain_id: Id,
    tip: Id,
    difficulty: DifficultyState,
}

impl MiningChain {

    pub fn experimental(
        chain_id: Id,
        checkpoint: Id,
        timestamp: u64,
    ) -> Result<Self, &'static str> {

        if chain_id == [0; 32] ||
            checkpoint == [0; 32] {
            return Err("invalid checkpoint");
        }

        Ok(Self {
            chain_id,
            tip: checkpoint,
            difficulty:
                DifficultyState::experimental(timestamp)?,
        })
    }

    pub fn height(&self) -> u64 {
        self.difficulty.height()
    }

    pub fn tip(&self) -> Id {
        self.tip
    }

    pub fn next_bits(&self) -> u32 {
        self.difficulty.next_bits()
    }

    pub fn total_work(&self) -> u128 {
        self.difficulty.total_work()
    }

    pub fn accept_work(
        &mut self,
        block: &QuantumBlock,
        miner: &Id,
        coinbase: u64,
        work: &WorkHeader,
        now: u64,
    ) -> Result<(), &'static str> {

        if block.chain_id != self.chain_id {
            return Err("wrong chain");
        }

        if block.previous != self.tip {
            return Err("wrong previous");
        }

        let bits = self.next_bits();

        let mut candidate = self.clone();

        candidate.difficulty.accept(
            block.height,
            block.timestamp,
            bits,
            now,
        )?;

        if !verify_binding(
            block,
            miner,
            coinbase,
            bits,
            work,
        ) {
            return Err("invalid proof of work");
        }

        candidate.tip = work.hash()?;

        *self = candidate;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::quantum_replay::{NETWORK, VERSION};
    use crate::quantum_mining::mining_header;
    use crate::quantum_pow::{
        search, MAX_ATTEMPTS, expected_work
    };
    use crate::quantum_money::reward;
    use std::sync::atomic::AtomicBool;

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const MINER: Id = [8; 32];
    const START: u64 = 100_000;

    fn state() -> MiningChain {
        MiningChain::experimental(
            CHAIN, CHECKPOINT, START
        ).unwrap()
    }

    fn block(
        chain: &MiningChain,
        timestamp: u64,
    ) -> QuantumBlock {

        let mut b = QuantumBlock {
            network: NETWORK.to_vec(),
            version: VERSION,
            chain_id: CHAIN,
            height: chain.height() + 1,
            previous: chain.tip(),
            timestamp,
            entries: vec![],
            state_root: [7; 32],
            hash: [0; 32],
        };

        b.seal().unwrap();
        b
    }

    fn mine(
        b: &QuantumBlock,
        bits: u32,
    ) -> WorkHeader {

        let header = mining_header(
            b,
            &MINER,
            reward(b.height),
            bits,
        ).unwrap();

        search(
            &header,
            MAX_ATTEMPTS,
            &AtomicBool::new(false),
        ).unwrap().unwrap()
    }

    fn append(
        chain: &mut MiningChain,
        timestamp: u64,
    ) {

        let b = block(chain, timestamp);
        let work = mine(&b, chain.next_bits());

        chain.accept_work(
            &b,
            &MINER,
            reward(b.height),
            &work,
            timestamp,
        ).unwrap();
    }

    #[test]
    fn mining_chain_01_initial_state() {

        let s = state();

        assert_eq!(s.height(), 0);
        assert_eq!(s.tip(), CHECKPOINT);
        assert_eq!(s.next_bits(), 8);
        assert_eq!(s.total_work(), 0);

        assert!(MiningChain::experimental(
            [0; 32], CHECKPOINT, START
        ).is_err());
    }

    #[test]
    fn mining_chain_02_first_block() {

        let mut s = state();

        let b = block(&s, START + 600);
        let w = mine(&b, s.next_bits());

        s.accept_work(
            &b, &MINER, reward(1),
            &w, START + 600
        ).unwrap();

        assert_eq!(s.height(), 1);
        assert_eq!(s.tip(), w.hash().unwrap());
        assert_eq!(s.total_work(), 256);
    }

    #[test]
    fn mining_chain_03_linked_blocks() {

        let mut s = state();

        append(&mut s, START + 600);
        let previous = s.tip();

        append(&mut s, START + 1200);

        assert_eq!(s.height(), 2);
        assert_ne!(s.tip(), previous);
        assert_eq!(s.total_work(), 512);
    }

    #[test]
    fn mining_chain_04_wrong_previous() {

        let mut s = state();
        let original = s.clone();

        let mut b = block(&s, START + 600);
        b.previous = [55; 32];
        b.seal().unwrap();

        let w = mine(&b, 8);

        assert!(s.accept_work(
            &b, &MINER, reward(1),
            &w, START + 600
        ).is_err());

        assert_eq!(s, original);
    }

    #[test]
    fn mining_chain_05_lower_difficulty() {

        let mut s = state();
        let original = s.clone();

        let b = block(&s, START + 600);
        let w = mine(&b, 7);

        assert!(s.accept_work(
            &b, &MINER, reward(1),
            &w, START + 600
        ).is_err());

        assert_eq!(s, original);
    }

    #[test]
    fn mining_chain_06_future_timestamp() {

        let mut s = state();
        let original = s.clone();

        let b = block(&s, START + 600);
        let w = mine(&b, 8);

        assert!(s.accept_work(
            &b, &MINER, reward(1),
            &w, START
        ).is_err());

        assert_eq!(s, original);
    }

    #[test]
    fn mining_chain_07_fast_adjustment() {

        let mut s = state();

        for h in 1..=10 {
            append(&mut s, START + h * 100);
        }

        assert_eq!(s.height(), 10);
        assert_eq!(s.next_bits(), 9);
        assert_eq!(s.total_work(), 2560);

        append(&mut s, START + 1600);

        assert_eq!(s.total_work(), 3072);
    }

    #[test]
    fn mining_chain_08_slow_adjustment() {

        let mut s = state();

        for h in 1..=10 {
            append(&mut s, START + h * 1500);
        }

        assert_eq!(s.next_bits(), 7);

        append(&mut s, START + 15600);

        assert_eq!(
            s.total_work(),
            10 * expected_work(8).unwrap()
                + expected_work(7).unwrap()
        );
    }

    #[test]
    fn mining_chain_09_replay_rejected() {

        let mut s = state();

        let b = block(&s, START + 600);
        let w = mine(&b, 8);

        s.accept_work(
            &b, &MINER, reward(1),
            &w, START + 600
        ).unwrap();

        let original = s.clone();

        assert!(s.accept_work(
            &b, &MINER, reward(1),
            &w, START + 600
        ).is_err());

        assert_eq!(s, original);
    }

    #[test]
    fn mining_chain_10_wrong_chain_atomic() {

        let mut s = state();
        let original = s.clone();

        let mut b = block(&s, START + 600);
        b.chain_id = [77; 32];
        b.seal().unwrap();

        let w = mine(&b, 8);

        assert!(s.accept_work(
            &b, &MINER, reward(1),
            &w, START + 600
        ).is_err());

        assert_eq!(s, original);
    }
}
