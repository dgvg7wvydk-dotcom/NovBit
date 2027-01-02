//! Step 3A: external integration tests using the actual public consensus API.
#![cfg(not(feature = "hybride01"))] // ecrit pour les montants caches ; le profil HYBRIDE01 a ses propres tests
use novbit_bulletproofs::{
    block::{Block, Coinbase},
    consensus::{ConsensusState, valid_work},
    crypto::{create_output, generate_key, public_key, random_blinding},
    difficulty::Target256,
    money::{reward, supply_at, UNIT},
};

fn reference() -> ConsensusState {
    ConsensusState::experimental_reference([93; 32], 100_000).unwrap()
}

fn mined(state: &ConsensusState, amount: u64) -> Block {
    let mut block = Block::new(state.height() + 1, state.tip(),
        state.timestamp() + 600, state.next_bits());
    let key = generate_key();
    let blind = random_blinding();
    block.coinbase = Some(Coinbase {
        id: [0; 32],
        output: create_output(public_key(&key), amount, &blind).unwrap(),
        range_proof: novbit_bulletproofs::crypto::prove_range(&[(amount, &blind)]).unwrap(),
        blinding: blind.to_bytes(),
    });
    block.seal().unwrap();
    for nonce in 0..1_000_000 {
        block.nonce = nonce;
        block.hash = block.calculate_hash().unwrap();
        if valid_work(&block.hash, block.bits) { return block; }
    }
    panic!("bounded test mining exhausted");
}

#[test]
fn canonical_acceptance_and_replay() {
    let mut state = reference();
    let mut peer = state.clone();
    let block = mined(&state, reward(state.height() + 1));
    let work = Target256::from_compact(block.bits).unwrap().work().unwrap();
    state.apply_block(&block, block.timestamp).unwrap();
    peer.apply_block(&block, block.timestamp).unwrap();
    assert_eq!(state, peer);
    assert_eq!(state.height(), 94);
    assert_eq!(state.issued(), supply_at(94));
    assert_eq!(state.work(), work);
    assert_eq!(state.tip(), block.hash);
    assert_eq!(state.ledger().unspent_count(), 1);
    let before = state.clone();
    assert_eq!(state.apply_block(&block, block.timestamp), Err("incorrect height"));
    assert_eq!(state, before);
}

#[test]
fn canonical_excess_reward_is_atomic() {
    let mut state = reference();
    let before = state.clone();
    let block = mined(&state, reward(94) + UNIT);
    assert_eq!(state.apply_block(&block, block.timestamp), Err("incorrect coinbase amount"));
    assert_eq!(state, before);
}

#[test]
fn canonical_insufficient_reward_is_atomic() {
    let mut state = reference();
    let before = state.clone();
    let block = mined(&state, reward(94) - UNIT);
    assert_eq!(state.apply_block(&block, block.timestamp), Err("incorrect coinbase amount"));
    assert_eq!(state, before);
}

#[test]
fn canonical_wrong_parent_is_atomic() {
    let mut state = reference();
    let before = state.clone();
    let mut block = mined(&state, reward(94));
    block.previous = [42; 32];
    assert_eq!(state.apply_block(&block, block.timestamp), Err("incorrect previous block"));
    assert_eq!(state, before);
}

// ----- Claude audit 3A.1: complementary tests (proposal, nothing removed) -----

fn mined_on(state: &ConsensusState, amount: u64, previous: [u8; 32]) -> Block {
    let mut block = Block::new(state.height() + 1, previous,
        state.timestamp() + 600, state.next_bits());
    let key = generate_key();
    let blind = random_blinding();
    block.coinbase = Some(Coinbase {
        id: [0; 32],
        output: create_output(public_key(&key), amount, &blind).unwrap(),
        range_proof: novbit_bulletproofs::crypto::prove_range(&[(amount, &blind)]).unwrap(),
        blinding: blind.to_bytes(),
    });
    block.seal().unwrap();
    for nonce in 0..1_000_000 {
        block.nonce = nonce;
        block.hash = block.calculate_hash().unwrap();
        if valid_work(&block.hash, block.bits) { return block; }
    }
    panic!("bounded test mining exhausted");
}

#[test]
fn canonical_reward_off_by_one_unit_is_atomic() {
    // Exact boundary: one indivisible unit above or below is refused.
    for amount in [reward(94) + 1, reward(94) - 1] {
        let mut state = reference();
        let before = state.clone();
        let block = mined(&state, amount);
        assert_eq!(state.apply_block(&block, block.timestamp), Err("incorrect coinbase amount"));
        assert_eq!(state, before);
    }
}

#[test]
fn canonical_authentically_mined_wrong_parent_is_atomic() {
    // The original test edits `previous` after mining; here the block is
    // genuinely mined on a foreign parent, so its header and PoW are valid.
    let mut state = reference();
    let before = state.clone();
    let block = mined_on(&state, reward(94), [42; 32]);
    assert!(block.verify_integrity().is_ok());
    assert_eq!(state.apply_block(&block, block.timestamp), Err("incorrect previous block"));
    assert_eq!(state, before);
}

#[test]
fn canonical_missing_coinbase_is_atomic() {
    let mut state = reference();
    let before = state.clone();
    let mut block = mined(&state, reward(94));
    block.coinbase = None;
    block.seal().unwrap();
    for nonce in 0..1_000_000 {
        block.nonce = nonce;
        block.hash = block.calculate_hash().unwrap();
        if valid_work(&block.hash, block.bits) { break; }
    }
    assert!(state.apply_block(&block, block.timestamp).is_err());
    assert_eq!(state, before);
}

#[test]
fn canonical_chain_of_blocks_supply_each_height() {
    let mut state = reference();
    for _ in 0..20 {
        let block = mined(&state, reward(state.height() + 1));
        state.apply_block(&block, block.timestamp).unwrap();
        assert_eq!(state.issued(), supply_at(state.height()));
    }
    assert_eq!(state.height(), 113);
    assert_eq!(state.ledger().unspent_count(), 20);
}

#[test]
fn canonical_competing_blocks_same_height() {
    // Two valid blocks on the same parent: each node accepts the first it
    // sees and refuses the other atomically. ConsensusState has no fork
    // choice: selecting the heaviest branch belongs to the reorganisation layer.
    let base = reference();
    let a = mined(&base, reward(94));
    let b = mined(&base, reward(94));
    assert_ne!(a.hash, b.hash);
    let (mut n1, mut n2) = (base.clone(), base.clone());
    n1.apply_block(&a, a.timestamp).unwrap();
    n2.apply_block(&b, b.timestamp).unwrap();
    for (node, other) in [(&mut n1, &b), (&mut n2, &a)] {
        let before = node.clone();
        assert_eq!(node.apply_block(other, other.timestamp), Err("incorrect height"));
        assert_eq!(*node, before);
    }
    assert_eq!(n1.work(), n2.work());
    assert_ne!(n1.tip(), n2.tip());
}

#[test]
fn canonical_future_timestamp_and_wrong_bits_are_atomic() {
    let mut state = reference();
    let before = state.clone();
    let block = mined(&state, reward(94));
    // Node clock 121 s behind the block timestamp.
    assert_eq!(state.apply_block(&block, block.timestamp - 121), Err("future timestamp"));
    assert_eq!(state, before);
    let mut wrong = block.clone();
    wrong.bits = 0x1f3fffc0; // harder target than expected: wrong difficulty
    assert_eq!(state.apply_block(&wrong, wrong.timestamp), Err("incorrect difficulty"));
    assert_eq!(state, before);
    state.apply_block(&block, block.timestamp - 120).unwrap();
}
