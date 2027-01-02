#![cfg(not(feature = "hybride01"))] // ecrit pour les montants caches ; le profil HYBRIDE01 a ses propres tests
use novbit_bulletproofs::block::{
    Block, Coinbase, MAX_BLOCK_ANCHORS,
    ANCHOR_BLOCK_VERSION,
};

use novbit_bulletproofs::consensus::{
    ConsensusState, valid_work,
};

use novbit_bulletproofs::crypto::{
    create_output, generate_key,
    public_key, random_blinding,
};

use novbit_bulletproofs::money::{
    reward, UNIT,
};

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

fn anchored() -> Block {
    let mut block = template(&reference());

    block.enable_anchors().unwrap();
    block.add_anchor([11; 32]).unwrap();

    mine(&mut block);

    block
}

#[test]
fn r1c07c_01_legacy_block_accepted() {
    let mut state = reference();
    let mut block = template(&state);

    mine(&mut block);

    state.apply_block(
        &block, block.timestamp
    ).unwrap();

    assert_eq!(state.issued(), 4700 * UNIT);
}

#[test]
fn r1c07c_02_native_anchor_mined() {
    let block = anchored();

    assert_eq!(
        block.version,
        ANCHOR_BLOCK_VERSION
    );

    assert!(valid_work(&block.hash, block.bits));

    assert!(
        block.contains_anchor(&[11; 32]).unwrap()
    );
}

#[test]
fn r1c07c_03_consensus_acceptance() {
    let mut state = reference();
    let block = anchored();

    state.apply_block(
        &block, block.timestamp
    ).unwrap();

    assert_eq!(state.tip(), block.hash);
    assert_eq!(state.height(), 94);
    assert_eq!(state.issued(), 4700 * UNIT);
}

#[test]
fn r1c07c_04_modified_anchor_rejected() {
    let mut block = anchored();

    block.anchors[0][0] ^= 1;

    assert!(block.verify_integrity().is_err());
}

#[test]
fn r1c07c_05_removed_anchor_rejected() {
    let mut block = anchored();

    block.anchors.clear();

    assert!(block.verify_integrity().is_err());
}

#[test]
fn r1c07c_06_duplicate_anchor_rejected() {
    let mut block = anchored();

    assert!(block.add_anchor([11; 32]).is_err());
}

#[test]
fn r1c07c_07_zero_anchor_rejected() {
    let mut block = anchored();

    assert!(block.add_anchor([0; 32]).is_err());
}

#[test]
fn r1c07c_08_legacy_anchor_rejected() {
    let mut block = template(&reference());

    block.anchors.push([11; 32]);

    assert!(block.validate_structure().is_err());
}

#[test]
fn r1c07c_09_canonical_order() {
    let mut block = template(&reference());

    block.enable_anchors().unwrap();

    block.add_anchor([30; 32]).unwrap();
    block.add_anchor([10; 32]).unwrap();
    block.add_anchor([20; 32]).unwrap();

    assert_eq!(
        block.anchors,
        vec![[10; 32], [20; 32], [30; 32]]
    );

    block.anchors.swap(0, 2);

    assert!(block.validate_structure().is_err());
}

#[test]
fn r1c07c_10_capacity_limit() {
    let mut block = template(&reference());

    block.enable_anchors().unwrap();

    for index in 1..=MAX_BLOCK_ANCHORS {
        block.add_anchor(
            [index as u8; 32]
        ).unwrap();
    }

    assert!(
        block.add_anchor([255; 32]).is_err()
    );
}

#[test]
fn r1c07c_11_coinbase_binding() {
    let mut block = anchored();

    let old_id = block.coinbase.as_ref().unwrap().id;

    block.add_anchor([22; 32]).unwrap();
    block.seal().unwrap();

    assert_ne!(
        block.coinbase.as_ref().unwrap().id,
        old_id
    );
}

#[test]
fn r1c07c_12_atomic_consensus_rejection() {
    let mut state = reference();
    let before = state.clone();

    let mut block = anchored();

    block.anchors[0][0] ^= 1;

    assert!(
        state.apply_block(
            &block, block.timestamp
        ).is_err()
    );

    assert_eq!(state, before);
}

#[test]
fn r1c07c_13_independent_nodes_agree() {
    let mut first = reference();
    let mut second = reference();

    let block = anchored();

    first.apply_block(
        &block, block.timestamp
    ).unwrap();

    second.apply_block(
        &block, block.timestamp
    ).unwrap();

    assert_eq!(first, second);
}

#[test]
fn r1c07c_14_two_linked_blocks() {
    let mut state = reference();

    let first = anchored();

    state.apply_block(
        &first, first.timestamp
    ).unwrap();

    let mut second = template(&state);

    second.enable_anchors().unwrap();
    second.add_anchor([22; 32]).unwrap();

    mine(&mut second);

    state.apply_block(
        &second, second.timestamp
    ).unwrap();

    assert_eq!(second.previous, first.hash);
    assert_eq!(state.height(), 95);
    assert_eq!(state.issued(), 4750 * UNIT);
}

#[test]
fn r1c07c_15_missing_anchor() {
    let block = anchored();

    assert!(
        !block.contains_anchor(&[99; 32]).unwrap()
    );
}

#[test]
fn r1c07c_16_unanchored_encoding_compact_target() {
    use novbit_bulletproofs::transaction_intent::NETWORK;

    let block = Block::new(
        94, [93; 32], 100_600, novbit_bulletproofs::difficulty::INITIAL_COMPACT
    );

    let mut expected = Vec::new();

    let domain = b"NOVBIT-CORE-BLOCK-V1";

    expected.extend_from_slice(
        &(domain.len() as u64).to_le_bytes()
    );
    expected.extend_from_slice(domain);

    expected.extend_from_slice(
        &(NETWORK.len() as u64).to_le_bytes()
    );
    expected.extend_from_slice(NETWORK);

    expected.extend_from_slice(
        &block.version.to_le_bytes()
    );
    expected.extend_from_slice(
        &94u64.to_le_bytes()
    );
    expected.extend_from_slice(&[93; 32]);
    expected.extend_from_slice(
        &100_600u64.to_le_bytes()
    );
    expected.extend_from_slice(
        &novbit_bulletproofs::difficulty::INITIAL_COMPACT.to_le_bytes()
    );
    expected.extend_from_slice(
        &0u64.to_le_bytes()
    );
    expected.extend_from_slice(
        &0u64.to_le_bytes()
    );
    expected.push(0);

    assert_eq!(
        block.canonical_bytes().unwrap(),
        expected
    );
}

#[test]
fn r1c07c_17_legacy_count_rejected_by_canonical_block() {
    let block = Block::new(94, [93; 32], 100_600, 8);
    assert!(block.canonical_bytes().is_err());
}
