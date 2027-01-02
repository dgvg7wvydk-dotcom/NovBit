#![forbid(unsafe_code)]

use novbit_bulletproofs::block::{
    Block, ANCHOR_BLOCK_VERSION,
};

use novbit_bulletproofs::consensus::{
    ConsensusState, valid_work,
};

use novbit_quantum_privacy_experiment::
    chain_anchor_r1c06::{
        PublicCheckpoint,
        PrivateOpening,
        NetworkId,
        verify_opening,
    };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeError {
    InvalidCheckpoint,
    InvalidOpening,
    InvalidBlock,
    InvalidWork,
    MissingCheckpoint,
    WrongTip,
    WrongHeight,
    ConsensusRejected,
}

pub fn attach_checkpoint(
    block: &mut Block,
    checkpoint: &PublicCheckpoint,
) -> Result<(), BridgeError> {

    if block.version != ANCHOR_BLOCK_VERSION {
        return Err(BridgeError::InvalidBlock);
    }

    block.add_anchor(checkpoint.commitment())
        .map_err(|_| BridgeError::InvalidBlock)
}

pub fn attach_encoded_checkpoint(
    block: &mut Block,
    encoded: &[u8],
) -> Result<(), BridgeError> {

    let checkpoint = PublicCheckpoint::decode(encoded)
        .map_err(|_| BridgeError::InvalidCheckpoint)?;

    attach_checkpoint(block, &checkpoint)
}

pub fn verify_block_checkpoint(
    block: &Block,
    checkpoint: &PublicCheckpoint,
) -> Result<(), BridgeError> {

    block.verify_integrity()
        .map_err(|_| BridgeError::InvalidBlock)?;

    if !valid_work(&block.hash, block.bits) {
        return Err(BridgeError::InvalidWork);
    }

    if !block.contains_anchor(
        &checkpoint.commitment()
    ).map_err(|_| BridgeError::InvalidBlock)? {

        return Err(BridgeError::MissingCheckpoint);
    }

    Ok(())
}

pub fn verify_tip_checkpoint(
    state: &ConsensusState,
    block: &Block,
    checkpoint: &PublicCheckpoint,
) -> Result<(), BridgeError> {

    if state.height() != block.height {
        return Err(BridgeError::WrongHeight);
    }

    if state.tip() != block.hash {
        return Err(BridgeError::WrongTip);
    }

    verify_block_checkpoint(block, checkpoint)
}

pub fn verify_private_checkpoint(
    state: &ConsensusState,
    block: &Block,
    network: &NetworkId,
    checkpoint: &PublicCheckpoint,
    opening: &PrivateOpening,
) -> Result<(), BridgeError> {

    verify_opening(network, checkpoint, opening)
        .map_err(|_| BridgeError::InvalidOpening)?;

    verify_tip_checkpoint(state, block, checkpoint)
}

pub fn accept_checkpoint_block(
    state: &mut ConsensusState,
    block: &Block,
    checkpoint: &PublicCheckpoint,
    now: u64,
) -> Result<(), BridgeError> {

    verify_block_checkpoint(block, checkpoint)?;

    let mut candidate = state.clone();

    candidate.apply_block(block, now)
        .map_err(|_| BridgeError::ConsensusRejected)?;

    verify_tip_checkpoint(
        &candidate, block, checkpoint
    )?;

    *state = candidate;

    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;

    use novbit_bulletproofs::block::Coinbase;

    use novbit_bulletproofs::crypto::{
        create_output, generate_key,
        public_key, random_blinding,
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

    fn trusted() -> TrustedState {
        TrustedState {
            registry: [9; 32],
            anchor: Anchor {
                generation: 1,
                digest: [8; 32],
            },
        }
    }

    fn reference() -> ConsensusState {
        ConsensusState::experimental_reference(
            [93; 32], 100_000
        ).unwrap()
    }

    fn template(state: &ConsensusState) -> Block {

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

        block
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

    fn fixture() -> (
        ConsensusState,
        Block,
        PublicCheckpoint,
        PrivateOpening,
    ) {

        let state = reference();

        let (checkpoint, opening) =
            prepare_checkpoint(NETWORK, trusted()).unwrap();

        let mut block = template(&state);

        attach_checkpoint(
            &mut block, &checkpoint
        ).unwrap();

        mine(&mut block);

        (state, block, checkpoint, opening)
    }

    #[test]
    fn bridge_01_real_checkpoint() {

        let (_, block, checkpoint, _) = fixture();

        assert_eq!(
            block.anchors,
            vec![checkpoint.commitment()]
        );
    }

    #[test]
    fn bridge_02_encoded_checkpoint() {

        let state = reference();

        let (checkpoint, _) =
            prepare_checkpoint(NETWORK, trusted()).unwrap();

        let mut block = template(&state);

        attach_encoded_checkpoint(
            &mut block, &checkpoint.encode()
        ).unwrap();

        assert_eq!(
            block.anchors[0],
            checkpoint.commitment()
        );
    }

    #[test]
    fn bridge_03_invalid_encoding() {

        let mut block = template(&reference());

        assert_eq!(
            attach_encoded_checkpoint(
                &mut block, &[0; 41]
            ),
            Err(BridgeError::InvalidCheckpoint)
        );

        assert!(block.anchors.is_empty());
    }

    #[test]
    fn bridge_04_mined_checkpoint() {

        let (_, block, checkpoint, _) = fixture();

        verify_block_checkpoint(
            &block, &checkpoint
        ).unwrap();
    }

    #[test]
    fn bridge_05_consensus_acceptance() {

        let (mut state, block, checkpoint, _) = fixture();

        accept_checkpoint_block(
            &mut state,
            &block,
            &checkpoint,
            block.timestamp,
        ).unwrap();

        assert_eq!(state.tip(), block.hash);
        assert_eq!(state.issued(), 4700 * UNIT);
    }

    #[test]
    fn bridge_06_private_opening() {

        let (mut state, block, checkpoint, opening) =
            fixture();

        accept_checkpoint_block(
            &mut state, &block,
            &checkpoint, block.timestamp,
        ).unwrap();

        verify_private_checkpoint(
            &state, &block, &NETWORK,
            &checkpoint, &opening,
        ).unwrap();
    }

    #[test]
    fn bridge_07_wrong_network() {

        let (mut state, block, checkpoint, opening) =
            fixture();

        accept_checkpoint_block(
            &mut state, &block,
            &checkpoint, block.timestamp,
        ).unwrap();

        assert_eq!(
            verify_private_checkpoint(
                &state, &block, &[99; 32],
                &checkpoint, &opening,
            ),
            Err(BridgeError::InvalidOpening)
        );
    }

    #[test]
    fn bridge_08_wrong_opening() {

        let (mut state, block, checkpoint, _) =
            fixture();

        let (_, wrong_opening) =
            prepare_checkpoint(NETWORK, trusted()).unwrap();

        accept_checkpoint_block(
            &mut state, &block,
            &checkpoint, block.timestamp,
        ).unwrap();

        assert_eq!(
            verify_private_checkpoint(
                &state, &block, &NETWORK,
                &checkpoint, &wrong_opening,
            ),
            Err(BridgeError::InvalidOpening)
        );
    }

    #[test]
    fn bridge_09_missing_checkpoint() {

        let (_, block, _, _) = fixture();

        let (other, _) =
            prepare_checkpoint(NETWORK, trusted()).unwrap();

        assert_eq!(
            verify_block_checkpoint(&block, &other),
            Err(BridgeError::MissingCheckpoint)
        );
    }

    #[test]
    fn bridge_10_modified_block() {

        let (_, mut block, checkpoint, _) = fixture();

        block.anchors[0][0] ^= 1;

        assert_eq!(
            verify_block_checkpoint(&block, &checkpoint),
            Err(BridgeError::InvalidBlock)
        );
    }

    #[test]
    fn bridge_11_unaccepted_block() {

        let (state, block, checkpoint, _) = fixture();

        assert_eq!(
            verify_tip_checkpoint(
                &state, &block, &checkpoint
            ),
            Err(BridgeError::WrongHeight)
        );
    }

    #[test]
    fn bridge_12_atomic_rejection() {

        let (mut state, block, _, _) = fixture();

        let before = state.clone();

        let (other, _) =
            prepare_checkpoint(NETWORK, trusted()).unwrap();

        assert!(
            accept_checkpoint_block(
                &mut state, &block,
                &other, block.timestamp,
            ).is_err()
        );

        assert_eq!(state, before);
    }

    #[test]
    fn bridge_13_duplicate_rejected() {

        let (_, mut block, checkpoint, _) = fixture();

        assert!(
            attach_checkpoint(
                &mut block, &checkpoint
            ).is_err()
        );
    }

    #[test]
    fn bridge_14_competing_tip() {

        let (mut state, block, checkpoint, _) = fixture();

        let mut competing = template(&state);

        mine(&mut competing);

        state.apply_block(
            &competing, competing.timestamp
        ).unwrap();

        assert_eq!(
            verify_tip_checkpoint(
                &state, &block, &checkpoint
            ),
            Err(BridgeError::WrongTip)
        );
    }

    #[test]
    fn bridge_15_two_real_checkpoints() {

        let mut state = reference();

        let (first, _) =
            prepare_checkpoint(NETWORK, trusted()).unwrap();

        let (second, _) =
            prepare_checkpoint(NETWORK, trusted()).unwrap();

        let mut block = template(&state);

        attach_checkpoint(&mut block, &first).unwrap();
        attach_checkpoint(&mut block, &second).unwrap();

        mine(&mut block);

        accept_checkpoint_block(
            &mut state, &block,
            &first, block.timestamp,
        ).unwrap();

        verify_tip_checkpoint(
            &state, &block, &second
        ).unwrap();
    }

    #[test]
    fn bridge_16_previous_tip_not_current() {

        let (mut state, first, checkpoint, _) = fixture();

        accept_checkpoint_block(
            &mut state, &first,
            &checkpoint, first.timestamp,
        ).unwrap();

        let mut second = template(&state);

        mine(&mut second);

        state.apply_block(
            &second, second.timestamp
        ).unwrap();

        assert_eq!(
            verify_tip_checkpoint(
                &state, &first, &checkpoint
            ),
            Err(BridgeError::WrongHeight)
        );

        assert_eq!(state.issued(), 4750 * UNIT);
    }
}
#[cfg(not(feature = "hybride01"))]
pub mod chain_proof_r1c09;

#[cfg(not(feature = "hybride01"))]
pub mod chain_reorganization_r1c10;

#[cfg(not(feature = "hybride01"))]
pub mod chain_storage_r1c11b;

#[cfg(not(feature = "hybride01"))]
pub mod chain_recovery_r1c12;

#[cfg(not(feature = "hybride01"))]
pub mod payment_proof_pp1;

#[cfg(not(feature = "hybride01"))]
pub mod crypto_lock_cl1;

#[cfg(not(feature = "hybride01"))]
pub mod payment_proof_pp2;

#[cfg(not(feature = "hybride01"))]
pub mod payment_registry_pp2_r2;

#[cfg(not(feature = "hybride01"))]
pub mod secure_payment_bridge_pp2_r3b;

#[cfg(not(feature = "hybride01"))]
pub mod payment_notification_pp3;

#[cfg(not(feature = "hybride01"))]
pub mod private_notification_pp3_r2;

#[cfg(not(feature = "hybride01"))]
pub mod payment_reorg_pp4;

#[cfg(not(feature = "hybride01"))]
pub mod payment_consensus_pp4_r2;

#[cfg(not(feature = "hybride01"))]
pub mod shield51_r1;

#[cfg(not(feature = "hybride01"))]
pub mod immune_consensus_r1;

#[cfg(not(feature = "hybride01"))]
pub mod immune_memory_r2;
#[cfg(not(feature = "hybride01"))]
pub mod immune_memory_windows_r2;

#[cfg(not(feature = "hybride01"))]
pub mod novbit_npt_01;

#[cfg(not(feature = "hybride01"))]
pub mod novbit_npt_02;

#[cfg(not(feature = "hybride01"))]
pub mod novbit_npt_03;

#[cfg(not(feature = "hybride01"))]
pub mod guardian_proof_r1;

#[cfg(not(feature = "hybride01"))]
pub mod guardian_proof_r2;

#[cfg(not(feature = "hybride01"))]
pub mod guardian_proof_r3;

#[cfg(not(feature = "hybride01"))]
pub mod guardian_proof_r4;

#[cfg(not(feature = "hybride01"))]
pub mod guardian_proof_r5;

#[cfg(not(feature = "hybride01"))]
pub mod guardian_brain_r1;

#[cfg(not(feature = "hybride01"))]
pub mod guardian_brain_r2;

#[cfg(not(feature = "hybride01"))]
pub mod guardian_memory_r3;

#[cfg(not(feature = "hybride01"))]
pub mod guardian_memory_r4;

#[cfg(not(feature = "hybride01"))]
pub mod chain_stream_candidate;

#[cfg(not(feature = "hybride01"))]
pub mod chain_block_journal_candidate;

#[cfg(not(feature = "hybride01"))]
pub mod chain_reorg_journal_candidate;

// Local read-only index candidate; not used by the consensus engine.
#[cfg(not(feature = "hybride01"))]
pub mod utxo_index_candidate;

// Abrupt termination harness is absent from production builds.
#[cfg(test)]
#[cfg(not(feature = "hybride01"))]
mod crash_lab_candidate;

// AGREG01 2b (B-01) : interdit une combinaison incoherente de features (coeur agrege avec noeud D01,
// ou l'inverse), y compris par unification de features Cargo. Erreur de COMPILATION, pas d'execution.
const _: () = assert!(
    novbit_bulletproofs::PROFIL_TESTNET == cfg!(feature = "testnet_prive")
        && novbit_bulletproofs::PROFIL_AGREG01 == cfg!(feature = "preuves_agregees")
        && novbit_bulletproofs::PROFIL_HYBRIDE01 == cfg!(feature = "hybride01"),
    "profils incoherents entre novbit_core_bridge et novbit_bulletproofs"
);
