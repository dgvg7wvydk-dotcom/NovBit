use std::collections::BTreeMap;

use novbit_bulletproofs::block::Block;

use novbit_bulletproofs::consensus::ConsensusState;

use novbit_quantum_privacy_experiment::
    chain_anchor_r1c06::{
        PublicCheckpoint,
        PrivateOpening,
        NetworkId,
        verify_opening,
    };

use crate::verify_block_checkpoint;

pub const MAX_TRACKED_BLOCKS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    Capacity,
    ConsensusRejected,
    UnknownBlock,
    WrongBlock,
    MissingCheckpoint,
    InvalidOpening,
    InvalidConfirmations,
    InsufficientConfirmations,
    Arithmetic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    pub height: u64,
    pub block_hash: [u8; 32],
    pub commitment: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedInclusion {
    pub height: u64,
    pub block_hash: [u8; 32],
    pub tip_height: u64,
    pub tip_hash: [u8; 32],
    pub confirmations: u64,
}

pub struct VerifiedChain {
    state: ConsensusState,
    blocks: BTreeMap<u64, Block>,
    capacity: usize,
}

impl VerifiedChain {

    pub fn new(
        state: ConsensusState,
        capacity: usize,
    ) -> Result<Self, ProofError> {

        if capacity == 0
            || capacity > MAX_TRACKED_BLOCKS
        {
            return Err(ProofError::Capacity);
        }

        Ok(Self {
            state,
            blocks: BTreeMap::new(),
            capacity,
        })
    }

    pub fn state(&self) -> &ConsensusState {
        &self.state
    }

    pub fn tracked_blocks(&self) -> usize {
        self.blocks.len()
    }

    pub fn append(
        &mut self,
        block: &Block,
        now: u64,
    ) -> Result<(), ProofError> {

        if self.blocks.len() >= self.capacity {
            return Err(ProofError::Capacity);
        }

        let mut candidate = self.state.clone();

        candidate.apply_block(block, now)
            .map_err(|_| ProofError::ConsensusRejected)?;

        if self.blocks.contains_key(&block.height) {
            return Err(ProofError::WrongBlock);
        }

        self.blocks.insert(
            block.height,
            block.clone(),
        );

        self.state = candidate;

        Ok(())
    }

    pub fn prove(
        &self,
        height: u64,
        checkpoint: &PublicCheckpoint,
    ) -> Result<InclusionProof, ProofError> {

        let block = self.blocks.get(&height)
            .ok_or(ProofError::UnknownBlock)?;

        verify_block_checkpoint(
            block, checkpoint,
        ).map_err(|_| ProofError::MissingCheckpoint)?;

        Ok(InclusionProof {
            height,
            block_hash: block.hash,
            commitment: checkpoint.commitment(),
        })
    }

    pub fn verify(
        &self,
        proof: &InclusionProof,
        checkpoint: &PublicCheckpoint,
        minimum_confirmations: u64,
    ) -> Result<VerifiedInclusion, ProofError> {

        if minimum_confirmations == 0 {
            return Err(
                ProofError::InvalidConfirmations
            );
        }

        let block = self.blocks.get(&proof.height)
            .ok_or(ProofError::UnknownBlock)?;

        if block.hash != proof.block_hash {
            return Err(ProofError::WrongBlock);
        }

        if proof.commitment != checkpoint.commitment() {
            return Err(ProofError::MissingCheckpoint);
        }

        verify_block_checkpoint(
            block, checkpoint,
        ).map_err(|_| ProofError::MissingCheckpoint)?;

        let confirmations = self.state.height()
            .checked_sub(block.height)
            .and_then(|n| n.checked_add(1))
            .ok_or(ProofError::Arithmetic)?;

        if confirmations < minimum_confirmations {
            return Err(
                ProofError::InsufficientConfirmations
            );
        }

        Ok(VerifiedInclusion {
            height: block.height,
            block_hash: block.hash,
            tip_height: self.state.height(),
            tip_hash: self.state.tip(),
            confirmations,
        })
    }

    pub fn verify_private(
        &self,
        proof: &InclusionProof,
        network: &NetworkId,
        checkpoint: &PublicCheckpoint,
        opening: &PrivateOpening,
        minimum_confirmations: u64,
    ) -> Result<VerifiedInclusion, ProofError> {

        verify_opening(
            network,
            checkpoint,
            opening,
        ).map_err(|_| ProofError::InvalidOpening)?;

        self.verify(
            proof,
            checkpoint,
            minimum_confirmations,
        )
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

    fn chain(capacity: usize) -> VerifiedChain {

        let state =
            ConsensusState::experimental_reference(
                [93; 32],
                100_000,
            ).unwrap();

        VerifiedChain::new(
            state, capacity,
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
        chain: &VerifiedChain,
        cp: Option<&PublicCheckpoint>,
    ) -> Block {

        let state = chain.state();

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
        chain: &mut VerifiedChain,
        cp: Option<&PublicCheckpoint>,
    ) -> Block {

        let block = candidate(chain, cp);

        chain.append(
            &block, block.timestamp,
        ).unwrap();

        block
    }

    fn fixture() -> (
        VerifiedChain,
        InclusionProof,
        PublicCheckpoint,
        PrivateOpening,
    ) {

        let mut chain = chain(16);

        let (cp, opening) = checkpoint();

        let block = append(
            &mut chain, Some(&cp),
        );

        let proof = chain.prove(
            block.height, &cp,
        ).unwrap();

        (chain, proof, cp, opening)
    }

    #[test]
    fn proof_01_first_inclusion() {

        let (chain, proof, cp, _) = fixture();

        let verified = chain.verify(
            &proof, &cp, 1,
        ).unwrap();

        assert_eq!(verified.confirmations, 1);
        assert_eq!(verified.height, 94);
    }

    #[test]
    fn proof_02_historical_inclusion() {

        let (mut chain, proof, cp, _) = fixture();

        append(&mut chain, None);
        append(&mut chain, None);
        append(&mut chain, None);

        let verified = chain.verify(
            &proof, &cp, 4,
        ).unwrap();

        assert_eq!(verified.confirmations, 4);
        assert_eq!(verified.tip_height, 97);
    }

    #[test]
    fn proof_03_insufficient_confirmations() {

        let (chain, proof, cp, _) = fixture();

        assert_eq!(
            chain.verify(&proof, &cp, 2),
            Err(
                ProofError::InsufficientConfirmations
            )
        );
    }

    #[test]
    fn proof_04_confirmation_threshold() {

        let (mut chain, proof, cp, _) = fixture();

        append(&mut chain, None);

        assert!(
            chain.verify(&proof, &cp, 2).is_ok()
        );
    }

    #[test]
    fn proof_05_zero_threshold_rejected() {

        let (chain, proof, cp, _) = fixture();

        assert_eq!(
            chain.verify(&proof, &cp, 0),
            Err(ProofError::InvalidConfirmations)
        );
    }

    #[test]
    fn proof_06_wrong_height() {

        let (chain, mut proof, cp, _) = fixture();

        proof.height = 999;

        assert_eq!(
            chain.verify(&proof, &cp, 1),
            Err(ProofError::UnknownBlock)
        );
    }

    #[test]
    fn proof_07_wrong_hash() {

        let (chain, mut proof, cp, _) = fixture();

        proof.block_hash[0] ^= 1;

        assert_eq!(
            chain.verify(&proof, &cp, 1),
            Err(ProofError::WrongBlock)
        );
    }

    #[test]
    fn proof_08_wrong_commitment() {

        let (chain, mut proof, cp, _) = fixture();

        proof.commitment[0] ^= 1;

        assert_eq!(
            chain.verify(&proof, &cp, 1),
            Err(ProofError::MissingCheckpoint)
        );
    }

    #[test]
    fn proof_09_missing_checkpoint() {

        let (chain, proof, _, _) = fixture();

        let (other, _) = checkpoint();

        assert_eq!(
            chain.prove(proof.height, &other),
            Err(ProofError::MissingCheckpoint)
        );
    }

    #[test]
    fn proof_10_private_verification() {

        let (mut chain, proof, cp, opening) =
            fixture();

        append(&mut chain, None);

        let verified = chain.verify_private(
            &proof,
            &NETWORK,
            &cp,
            &opening,
            2,
        ).unwrap();

        assert_eq!(verified.confirmations, 2);
    }

    #[test]
    fn proof_11_wrong_private_network() {

        let (chain, proof, cp, opening) = fixture();

        assert_eq!(
            chain.verify_private(
                &proof,
                &[99; 32],
                &cp,
                &opening,
                1,
            ),
            Err(ProofError::InvalidOpening)
        );
    }

    #[test]
    fn proof_12_wrong_private_opening() {

        let (chain, proof, cp, _) = fixture();

        let (_, wrong) = checkpoint();

        assert_eq!(
            chain.verify_private(
                &proof,
                &NETWORK,
                &cp,
                &wrong,
                1,
            ),
            Err(ProofError::InvalidOpening)
        );
    }

    #[test]
    fn proof_13_invalid_parent_atomic() {

        let (mut chain, _, _, _) = fixture();

        let before = chain.state().clone();

        let mut block = candidate(&chain, None);

        block.previous = [55; 32];

        mine(&mut block);

        assert_eq!(
            chain.append(
                &block, block.timestamp,
            ),
            Err(ProofError::ConsensusRejected)
        );

        assert_eq!(chain.state(), &before);
        assert_eq!(chain.tracked_blocks(), 1);
    }

    #[test]
    fn proof_14_duplicate_block_rejected() {

        let mut chain = chain(16);

        let block = append(&mut chain, None);

        let before = chain.state().clone();

        assert_eq!(
            chain.append(
                &block, block.timestamp,
            ),
            Err(ProofError::ConsensusRejected)
        );

        assert_eq!(chain.state(), &before);
    }

    #[test]
    fn proof_15_competing_branch_rejected() {

        let mut first = chain(16);
        let mut second = chain(16);

        let (cp, _) = checkpoint();

        let block = append(
            &mut first, Some(&cp),
        );

        let proof = first.prove(
            block.height, &cp,
        ).unwrap();

        append(&mut second, None);

        assert_eq!(
            second.verify(&proof, &cp, 1),
            Err(ProofError::WrongBlock)
        );
    }

    #[test]
    fn proof_16_capacity_atomic() {

        let mut chain = chain(1);

        append(&mut chain, None);

        let block = candidate(&chain, None);

        let before = chain.state().clone();

        assert_eq!(
            chain.append(
                &block, block.timestamp,
            ),
            Err(ProofError::Capacity)
        );

        assert_eq!(chain.state(), &before);
        assert_eq!(chain.tracked_blocks(), 1);
    }

    #[test]
    fn proof_17_invalid_capacity() {

        let state = chain(1).state().clone();

        assert!(matches!(
            VerifiedChain::new(state.clone(), 0),
            Err(ProofError::Capacity)
        ));

        assert!(matches!(
            VerifiedChain::new(
                state,
                MAX_TRACKED_BLOCKS + 1,
            ),
            Err(ProofError::Capacity)
        ));
    }

    #[test]
    fn proof_18_monetary_conservation() {

        let (mut chain, proof, cp, _) = fixture();

        append(&mut chain, None);
        append(&mut chain, None);

        assert_eq!(
            chain.state().issued(),
            4800 * UNIT
        );

        assert_eq!(
            chain.verify(
                &proof, &cp, 3,
            ).unwrap().confirmations,
            3
        );
    }

    #[test]
    fn proof_19_unaccepted_block_not_provable() {

        let chain = chain(16);

        let (cp, _) = checkpoint();

        let block = candidate(
            &chain, Some(&cp),
        );

        assert_eq!(
            chain.prove(block.height, &cp),
            Err(ProofError::UnknownBlock)
        );
    }

    #[test]
    fn proof_20_multiple_checkpoints() {

        let mut chain = chain(16);

        let (first, _) = checkpoint();
        let (second, _) = checkpoint();

        let a = append(
            &mut chain, Some(&first),
        );

        let b = append(
            &mut chain, Some(&second),
        );

        let pa = chain.prove(
            a.height, &first,
        ).unwrap();

        let pb = chain.prove(
            b.height, &second,
        ).unwrap();

        assert_eq!(
            chain.verify(
                &pa, &first, 1,
            ).unwrap().confirmations,
            2
        );

        assert_eq!(
            chain.verify(
                &pb, &second, 1,
            ).unwrap().confirmations,
            1
        );
    }
}