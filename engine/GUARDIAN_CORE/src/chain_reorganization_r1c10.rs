use novbit_bulletproofs::difficulty::Work320;
use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use novbit_quantum_privacy_experiment::
    chain_anchor_r1c06::{
        PublicCheckpoint,
        PrivateOpening,
        NetworkId,
    };

use crate::chain_proof_r1c09::{
    VerifiedChain,
    InclusionProof,
    VerifiedInclusion,
    ProofError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReorgError {
    InvalidBranch,
    InsufficientWork,
    Capacity,
    Arithmetic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReorgOutcome {
    pub old_tip: [u8; 32],
    pub new_tip: [u8; 32],
    pub old_height: u64,
    pub new_height: u64,
    pub old_work: Work320,
    pub new_work: Work320,
    pub disconnected: Vec<[u8; 32]>,
    pub connected: Vec<[u8; 32]>,
}

pub struct ReorganizableChain {
    base: ConsensusState,
    active: VerifiedChain,
    history: Vec<Block>,
    capacity: usize,
}

impl ReorganizableChain {

    pub fn new(
        base: ConsensusState,
        capacity: usize,
    ) -> Result<Self, ProofError> {

        let active = VerifiedChain::new(
            base.clone(),
            capacity,
        )?;

        Ok(Self {
            base,
            active,
            history: Vec::new(),
            capacity,
        })
    }

    pub fn state(&self) -> &ConsensusState {
        self.active.state()
    }

    pub fn tracked_blocks(&self) -> usize {
        self.history.len()
    }

    pub fn append(
        &mut self,
        block: &Block,
        now: u64,
    ) -> Result<(), ProofError> {

        self.active.append(block, now)?;

        self.history.push(block.clone());

        Ok(())
    }

    pub fn prove(
        &self,
        height: u64,
        checkpoint: &PublicCheckpoint,
    ) -> Result<InclusionProof, ProofError> {

        self.active.prove(height, checkpoint)
    }

    pub fn verify(
        &self,
        proof: &InclusionProof,
        checkpoint: &PublicCheckpoint,
        minimum: u64,
    ) -> Result<VerifiedInclusion, ProofError> {

        self.active.verify(
            proof, checkpoint, minimum,
        )
    }

    pub fn verify_private(
        &self,
        proof: &InclusionProof,
        network: &NetworkId,
        checkpoint: &PublicCheckpoint,
        opening: &PrivateOpening,
        minimum: u64,
    ) -> Result<VerifiedInclusion, ProofError> {

        self.active.verify_private(
            proof,
            network,
            checkpoint,
            opening,
            minimum,
        )
    }

    // The branch must contain every block after
    // the same trusted experimental base.

    pub fn consider_branch(
        &mut self,
        branch: &[Block],
        now: u64,
    ) -> Result<ReorgOutcome, ReorgError> {

        if branch.is_empty() {
            return Err(ReorgError::InvalidBranch);
        }

        if branch.len() > self.capacity {
            return Err(ReorgError::Capacity);
        }

        // Rebuild and validate the entire candidate
        // without modifying the active chain.

        let mut candidate = VerifiedChain::new(
            self.base.clone(),
            self.capacity,
        ).map_err(|_| ReorgError::Capacity)?;

        for block in branch {

            candidate.append(block, now)
                .map_err(
                    |_| ReorgError::InvalidBranch
                )?;
        }

        let old_work = self.state().work();
        let new_work = candidate.state().work();

        // Equal work never replaces the active chain.

        if new_work <= old_work {
            return Err(
                ReorgError::InsufficientWork
            );
        }

        let common = self.history.iter()
            .zip(branch.iter())
            .take_while(|(a, b)| a.hash == b.hash)
            .count();

        let disconnected = self.history[common..]
            .iter()
            .rev()
            .map(|block| block.hash)
            .collect();

        let connected = branch[common..]
            .iter()
            .map(|block| block.hash)
            .collect();

        let outcome = ReorgOutcome {
            old_tip: self.state().tip(),
            new_tip: candidate.state().tip(),
            old_height: self.state().height(),
            new_height: candidate.state().height(),
            old_work,
            new_work,
            disconnected,
            connected,
        };

        let new_history = branch.to_vec();

        // Commit only after complete validation.

        self.active = candidate;
        self.history = new_history;

        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::attach_checkpoint;

    use novbit_bulletproofs::block::Coinbase;
    use novbit_bulletproofs::consensus::valid_work;

    use novbit_bulletproofs::crypto::{
        create_output,
        generate_key,
        public_key,
        random_blinding,
    };

    use novbit_bulletproofs::money::{
        reward, UNIT,
    };

    use novbit_quantum_privacy_experiment::
        chain_anchor_r1c06::prepare_checkpoint;

    use novbit_quantum_privacy_experiment::
        secure_anchor_r1c04::TrustedState;

    use novbit_quantum_privacy_experiment::
        persistent_replay_r1c::Anchor;

    const NETWORK: NetworkId = [7; 32];

    fn checkpoint() -> (
        PublicCheckpoint,
        PrivateOpening,
    ) {

        prepare_checkpoint(
            NETWORK,
            TrustedState {
                registry: [9; 32],
                anchor: Anchor {
                    generation: 1,
                    digest: [8; 32],
                },
            },
        ).unwrap()
    }

    fn base() -> ConsensusState {

        ConsensusState::experimental_reference(
            [93; 32],
            100_000,
        ).unwrap()
    }

    fn chain() -> ReorganizableChain {

        ReorganizableChain::new(
            base(), 16,
        ).unwrap()
    }

    fn mine(block: &mut Block) {

        block.seal().unwrap();

        for nonce in 0..1_000_000u64 {

            block.nonce = nonce;
            block.hash = block.calculate_hash().unwrap();

            if valid_work(&block.hash, block.bits) {
                return;
            }
        }

        panic!("experimental mining limit reached");
    }

    fn candidate(
        state: &ConsensusState,
        cp: Option<&PublicCheckpoint>,
    ) -> Block {

        let mut block = Block::new(
            state.height() + 1,
            state.tip(),
            state.timestamp() + 600,
            state.next_bits(),
        );

        let key = generate_key();
        let blind = random_blinding();

        block.coinbase = Some(Coinbase {
            id: [0; 32],
            output: create_output(
                public_key(&key),
                reward(block.height),
                &blind,
            ).unwrap(),
            range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });

        block.enable_anchors().unwrap();

        if let Some(cp) = cp {
            attach_checkpoint(
                &mut block, cp,
            ).unwrap();
        }

        mine(&mut block);

        block
    }

    fn append(
        chain: &mut ReorganizableChain,
        cp: Option<&PublicCheckpoint>,
    ) -> Block {

        let block = candidate(
            chain.state(), cp,
        );

        chain.append(
            &block, block.timestamp,
        ).unwrap();

        block
    }

    fn branch(
        count: usize,
        cp: Option<&PublicCheckpoint>,
    ) -> Vec<Block> {

        let mut chain = chain();
        let mut blocks = Vec::new();

        for i in 0..count {

            let selected = if i == 0 {
                cp
            } else {
                None
            };

            blocks.push(
                append(&mut chain, selected)
            );
        }

        blocks
    }

    fn adopt(
        chain: &mut ReorganizableChain,
        blocks: &[Block],
    ) -> Result<ReorgOutcome, ReorgError> {

        chain.consider_branch(
            blocks, 200_000,
        )
    }

    #[test]
    fn reorg_01_superior_work() {

        let mut active = chain();

        append(&mut active, None);

        let other = branch(2, None);

        let result = adopt(
            &mut active, &other,
        ).unwrap();

        assert!(result.new_work > result.old_work);
        assert_eq!(active.state().tip(), other[1].hash);
    }

    #[test]
    fn reorg_02_equal_work_rejected() {

        let mut active = chain();

        append(&mut active, None);

        let before = active.state().clone();

        assert_eq!(
            adopt(&mut active, &branch(1, None)),
            Err(ReorgError::InsufficientWork)
        );

        assert_eq!(active.state(), &before);
    }

    #[test]
    fn reorg_03_lower_work_rejected() {

        let mut active = chain();

        append(&mut active, None);
        append(&mut active, None);

        let before = active.state().clone();

        assert_eq!(
            adopt(&mut active, &branch(1, None)),
            Err(ReorgError::InsufficientWork)
        );

        assert_eq!(active.state(), &before);
    }

    #[test]
    fn reorg_04_orphaned_proof_rejected() {

        let mut active = chain();

        let (cp, _) = checkpoint();

        let old = append(
            &mut active, Some(&cp),
        );

        let proof = active.prove(
            old.height, &cp,
        ).unwrap();

        adopt(
            &mut active, &branch(2, None),
        ).unwrap();

        assert_eq!(
            active.verify(&proof, &cp, 1),
            Err(ProofError::WrongBlock)
        );
    }

    #[test]
    fn reorg_05_new_checkpoint_verified() {

        let mut active = chain();

        append(&mut active, None);

        let (cp, _) = checkpoint();

        let other = branch(2, Some(&cp));

        adopt(&mut active, &other).unwrap();

        let proof = active.prove(
            other[0].height, &cp,
        ).unwrap();

        assert_eq!(
            active.verify(
                &proof, &cp, 2,
            ).unwrap().confirmations,
            2
        );
    }

    #[test]
    fn reorg_06_private_opening_verified() {

        let mut active = chain();

        append(&mut active, None);

        let (cp, opening) = checkpoint();

        let other = branch(2, Some(&cp));

        adopt(&mut active, &other).unwrap();

        let proof = active.prove(
            other[0].height, &cp,
        ).unwrap();

        assert!(
            active.verify_private(
                &proof,
                &NETWORK,
                &cp,
                &opening,
                2,
            ).is_ok()
        );
    }

    #[test]
    fn reorg_07_invalid_parent_atomic() {

        let mut active = chain();

        append(&mut active, None);

        let before = active.state().clone();

        let mut other = branch(2, None);

        other[1].previous = [99; 32];

        mine(&mut other[1]);

        assert_eq!(
            adopt(&mut active, &other),
            Err(ReorgError::InvalidBranch)
        );

        assert_eq!(active.state(), &before);
        assert_eq!(active.tracked_blocks(), 1);
    }

    #[test]
    fn reorg_08_invalid_hash_atomic() {

        let mut active = chain();

        append(&mut active, None);

        let before = active.state().clone();

        let mut other = branch(2, None);

        other[1].hash[0] ^= 1;

        assert_eq!(
            adopt(&mut active, &other),
            Err(ReorgError::InvalidBranch)
        );

        assert_eq!(active.state(), &before);
    }

    #[test]
    fn reorg_09_empty_branch_rejected() {

        let mut active = chain();

        assert_eq!(
            adopt(&mut active, &[]),
            Err(ReorgError::InvalidBranch)
        );
    }

    #[test]
    fn reorg_10_capacity_rejected() {

        let mut active =
            ReorganizableChain::new(
                base(), 1,
            ).unwrap();

        append(&mut active, None);

        let before = active.state().clone();

        assert_eq!(
            adopt(&mut active, &branch(2, None)),
            Err(ReorgError::Capacity)
        );

        assert_eq!(active.state(), &before);
    }

    #[test]
    fn reorg_11_disconnected_order() {

        let mut active = chain();

        let first = append(&mut active, None);
        let second = append(&mut active, None);

        let other = branch(3, None);

        let result = adopt(
            &mut active, &other,
        ).unwrap();

        assert_eq!(
            result.disconnected,
            vec![second.hash, first.hash]
        );

        assert_eq!(
            result.connected,
            other.iter()
                .map(|b| b.hash)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn reorg_12_common_ancestor_preserved() {

        let mut active = chain();

        let (cp, _) = checkpoint();

        let common = append(
            &mut active, Some(&cp),
        );

        let proof = active.prove(
            common.height, &cp,
        ).unwrap();

        let old = append(&mut active, None);

        let mut alternative = chain();

        alternative.append(
            &common, common.timestamp,
        ).unwrap();

        let second = append(
            &mut alternative, None,
        );

        let third = append(
            &mut alternative, None,
        );

        let result = adopt(
            &mut active,
            &[common, second.clone(), third.clone()],
        ).unwrap();

        assert_eq!(
            result.disconnected,
            vec![old.hash]
        );

        assert_eq!(
            result.connected,
            vec![second.hash, third.hash]
        );

        assert_eq!(
            active.verify(
                &proof, &cp, 3,
            ).unwrap().confirmations,
            3
        );
    }

    #[test]
    fn reorg_13_monetary_conservation() {

        let mut active = chain();

        append(&mut active, None);
        append(&mut active, None);

        adopt(
            &mut active, &branch(3, None),
        ).unwrap();

        assert_eq!(
            active.state().issued(),
            4800 * UNIT
        );
    }

    #[test]
    fn reorg_14_consensus_state_identical() {

        let mut active = chain();

        append(&mut active, None);

        let other = branch(3, None);

        let mut independent = base();

        for block in &other {

            independent.apply_block(
                block, 200_000,
            ).unwrap();
        }

        adopt(&mut active, &other).unwrap();

        assert_eq!(
            active.state(),
            &independent
        );
    }

    #[test]
    fn reorg_15_append_after_switch() {

        let mut active = chain();

        append(&mut active, None);

        let other = branch(2, None);

        adopt(&mut active, &other).unwrap();

        let next = append(&mut active, None);

        assert_eq!(
            next.previous,
            other[1].hash
        );

        assert_eq!(active.state().height(), 96);
        assert_eq!(active.tracked_blocks(), 3);
    }

    #[test]
    fn reorg_16_old_branch_cannot_return() {

        let mut active = chain();

        let old = append(&mut active, None);

        adopt(
            &mut active, &branch(2, None),
        ).unwrap();

        assert_eq!(
            adopt(&mut active, &[old]),
            Err(ReorgError::InsufficientWork)
        );
    }

    #[test]
    fn reorg_17_checkpoint_reincluded() {

        let mut active = chain();

        let (cp, _) = checkpoint();

        let old = append(
            &mut active, Some(&cp),
        );

        let old_proof = active.prove(
            old.height, &cp,
        ).unwrap();

        let other = branch(2, Some(&cp));

        adopt(&mut active, &other).unwrap();

        assert_eq!(
            active.verify(&old_proof, &cp, 1),
            Err(ProofError::WrongBlock)
        );

        let new_proof = active.prove(
            other[0].height, &cp,
        ).unwrap();

        assert!(
            active.verify(
                &new_proof, &cp, 2,
            ).is_ok()
        );
    }

    #[test]
    fn reorg_18_duplicate_block_rejected() {

        let mut active = chain();

        let other = branch(1, None);

        assert_eq!(
            adopt(
                &mut active,
                &[other[0].clone(), other[0].clone()],
            ),
            Err(ReorgError::InvalidBranch)
        );

        assert_eq!(active.tracked_blocks(), 0);
    }

    #[test]
    fn reorg_19_future_block_rejected() {

        let mut active = chain();

        let other = branch(2, None);

        let before = active.state().clone();

        assert_eq!(
            active.consider_branch(
                &other, 100_000,
            ),
            Err(ReorgError::InvalidBranch)
        );

        assert_eq!(active.state(), &before);
    }

    #[test]
    fn reorg_20_failed_switch_preserves_proof() {

        let mut active = chain();

        let (cp, _) = checkpoint();

        let old = append(
            &mut active, Some(&cp),
        );

        let proof = active.prove(
            old.height, &cp,
        ).unwrap();

        let mut other = branch(2, None);

        other[1].hash[0] ^= 1;

        assert!(
            adopt(&mut active, &other).is_err()
        );

        assert!(
            active.verify(
                &proof, &cp, 1,
            ).is_ok()
        );
    }
}