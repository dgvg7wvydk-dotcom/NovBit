//! Step 3A: external integration tests using the actual public consensus API.
#![cfg(not(feature = "hybride01"))] // ecrit pour les montants caches ; le profil HYBRIDE01 a ses propres tests
use novbit_bulletproofs::{
    block::{Block, Coinbase},
    consensus::{ConsensusState, valid_work},
    crypto::{create_output, generate_key, public_key, random_blinding},
    money::{reward, supply_at},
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

// Each rejection must preserve the entire state, not just its balance.
fn rejected(state: &mut ConsensusState, block: &Block, now: u64, reason: &'static str) {
    let before = state.clone();
    assert_eq!(state.apply_block(block, now), Err(reason));
    assert_eq!(*state, before);
}

#[test]
fn canonical_timestamp_boundaries() {
    let mut state = reference();
    let mut block = mined(&state, reward(94));
    block.timestamp = state.timestamp();
    rejected(&mut state, &block, 100_600, "non increasing timestamp");
    block.timestamp = 100_721;
    rejected(&mut state, &block, 100_600, "future timestamp");
    let block = mined(&state, reward(94));
    state.apply_block(&block, block.timestamp - 120).unwrap();
    assert_eq!(state.issued(), supply_at(94));
}

#[test]
fn canonical_wrong_difficulty_and_invalid_work() {
    let mut state = reference();
    let mut block = mined(&state, reward(94));
    let now = block.timestamp;
    block.bits = 0x2000fffe;
    rejected(&mut state, &block, now, "incorrect difficulty");
    block.bits = state.next_bits();
    block.hash = [255; 32];
    rejected(&mut state, &block, now, "insufficient proof of work");
}

#[test]
fn canonical_forged_hash_with_valid_work() {
    let mut state = reference();
    let mut block = mined(&state, reward(94));
    let now = block.timestamp;
    let actual = block.hash;
    block.hash = if actual == [0; 32] { let mut h = [0; 32]; h[31] = 1; h } else { [0; 32] };
    assert!(valid_work(&block.hash, block.bits));
    rejected(&mut state, &block, now, "invalid block hash");
}

#[test]
fn canonical_competing_blocks_cannot_both_extend_tip() {
    let mut state = reference();
    let a = mined(&state, reward(94));
    let b = mined(&state, reward(94));
    assert_ne!(a.hash, b.hash);
    state.apply_block(&a, a.timestamp).unwrap();
    rejected(&mut state, &b, b.timestamp, "incorrect height");
    let next = mined(&state, reward(95));
    state.apply_block(&next, next.timestamp).unwrap();
    assert_eq!(state.height(), 95);
    assert_eq!(state.issued(), supply_at(95));
    assert_eq!(state.ledger().unspent_count(), 2);
}
