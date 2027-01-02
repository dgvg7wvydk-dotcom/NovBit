//! Claude — points EXT du retour Reddit vérifiés sur le VRAI moteur (ConsensusState::apply_block,
//! ReorganizableChain::consider_branch, fonctions monétaires publiques), avec des blocs réellement
//! minés. Aucune copie locale de la logique de consensus (réponse au chantier C1).
use novbit_bulletproofs::block::{Block, Coinbase};
use novbit_bulletproofs::consensus::{valid_work, ConsensusState, MAX_FUTURE_SECONDS};
use novbit_bulletproofs::crypto::{create_output, generate_key, public_key, random_blinding};
use novbit_bulletproofs::difficulty::TARGET_SECONDS;
use novbit_bulletproofs::money::*;
use novbit_core_bridge::chain_reorganization_r1c10::{ReorgError, ReorganizableChain};

const NOW: u64 = u64::MAX / 2;
fn base() -> ConsensusState { ConsensusState::experimental_reference([95; 32], 100_000).unwrap() }

fn mine_at(state: &ConsensusState, timestamp: u64, salt: u64) -> Block {
    let mut block = Block::new(state.height() + 1, state.tip(), timestamp, state.next_bits());
    let key = generate_key(); let blind = random_blinding();
    block.coinbase = Some(Coinbase { id: [0; 32], output: create_output(public_key(&key), reward(block.height), &blind).unwrap(), range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(), blinding: blind.to_bytes() });
    block.seal().unwrap();
    for nonce in (salt << 40)..(salt << 40) + 50_000_000 {
        block.nonce = nonce; block.hash = block.calculate_hash().unwrap();
        if valid_work(&block.hash, block.bits) { return block; }
    }
    panic!("mining limit");
}
fn branch(from: &ConsensusState, n: usize, salt: u64) -> Vec<Block> {
    let mut st = from.clone(); let mut v = Vec::new();
    for i in 0..n { let b = mine_at(&st, st.timestamp() + 600 + i as u64, salt); st.apply_block(&b, NOW).unwrap(); v.push(b); }
    v
}

// EXT-01 halving 210 000 (et non 100 comme l'ancien Python)
#[test]
fn ext01_halving_boundaries_real_reward_function() {
    assert_eq!(HALVING_INTERVAL, 210_000);
    assert_eq!(reward(0), 0);
    assert_eq!(reward(1), 50 * UNIT);
    assert_eq!(reward(209_999), 50 * UNIT);
    assert_eq!(reward(210_000), 25 * UNIT);
    assert_eq!(reward(210_001), 25 * UNIT);
    assert_eq!(reward(419_999), 25 * UNIT);
    assert_eq!(reward(420_000), 1_250_000_000);
    assert_eq!(reward(64 * 210_000), 0);
}

// EXT-02 plafond : émission théorique exacte <= 21 M, monotone, plus rien après la dernière récompense
#[test]
fn ext02_supply_cap_real_functions() {
    assert_eq!(theoretical_supply(), 2_099_994_997_690_000);
    assert!(theoretical_supply() <= MAX_SUPPLY);
    let mut last = 0;
    for h in [0u64, 1, 93, 94, 209_999, 210_000, 6_929_999, 6_930_000, 13_440_000, u64::MAX] {
        let s = supply_at(h); assert!(s >= last && s <= MAX_SUPPLY, "{h}"); last = s;
    }
    let end = (1..=64u64).map(|k| k * 210_000).find(|h| reward(*h) == 0).unwrap();
    assert_eq!(supply_at(end), theoretical_supply());
    assert_eq!(supply_at(end + 1_000_000), theoretical_supply());
    assert_eq!(remaining_issuance(0), theoretical_supply());
}

// EXT-03 objectif 600 s (et non 10 s)
#[test]
fn ext03_target_spacing() { assert_eq!(TARGET_SECONDS, 600); }

// EXT-04 montants : entiers atomiques bornés, jamais de flottant
#[test]
fn ext04_amount_bounds() {
    assert!(!valid_amount(0));
    assert!(valid_amount(1));
    assert!(valid_amount(MAX_SUPPLY));
    assert!(!valid_amount(MAX_SUPPLY + 1));
}

// EXT-07 horodatages sur apply_block : strictement croissants, au plus +120 s
#[test]
fn ext07_timestamps_through_real_apply_block() {
    assert_eq!(MAX_FUTURE_SECONDS, 120);
    let st = base(); let now = st.timestamp() + 10_000;
    let b = mine_at(&st, now + 121, 1);
    assert_eq!(st.clone().apply_block(&b, now), Err("future timestamp"));
    let ok = mine_at(&st, now + 120, 2);
    let mut s2 = st.clone(); assert!(s2.apply_block(&ok, now).is_ok());
    let same = mine_at(&s2, s2.timestamp(), 3);
    assert_eq!(s2.clone().apply_block(&same, NOW), Err("non increasing timestamp"));
}

// Difficulté imposée par le consensus, pas choisie par le mineur ; rejet sans mutation d'état
#[test]
fn ext06b_wrong_difficulty_and_rejected_block_leaves_state_unchanged() {
    let st = base();
    let mut b = mine_at(&st, st.timestamp() + 600, 4);
    b.bits = st.next_bits() - 1; b.seal().unwrap(); b.hash = b.calculate_hash().unwrap();
    let mut s2 = st.clone();
    assert!(s2.apply_block(&b, NOW).is_err());
    assert_eq!(s2, st);
}

// EXT-06 travail cumulé via le VRAI ReorganizableChain
#[test]
fn ext06_reorg_by_cumulative_work_real_engine() {
    let b = base();
    let mut chain = ReorganizableChain::new(b.clone(), 16).unwrap();
    let a = branch(&b, 3, 10);
    for blk in &a { chain.append(blk, NOW).unwrap(); }
    let tip_a = chain.state().tip();
    // Même travail (3 blocs, même difficulté) : la branche active est conservée.
    assert_eq!(chain.consider_branch(&branch(&b, 3, 11), NOW).err(), Some(ReorgError::InsufficientWork));
    assert_eq!(chain.state().tip(), tip_a);
    // Moins de travail : refus.
    assert_eq!(chain.consider_branch(&branch(&b, 2, 12), NOW).err(), Some(ReorgError::InsufficientWork));
    // Branche invalide (bloc altéré) : refus, état actif inchangé.
    let mut bad = branch(&b, 4, 13); bad[2].nonce ^= 1;
    assert!(chain.consider_branch(&bad, NOW).is_err());
    assert_eq!(chain.state().tip(), tip_a);
    // Plus de travail : réorganisation.
    let c = branch(&b, 4, 14);
    let out = chain.consider_branch(&c, NOW).unwrap();
    assert!(out.new_work > out.old_work);
    assert_eq!(chain.state().tip(), c[3].hash);
    assert_eq!(chain.state().issued(), supply_at(chain.state().height()));
}

// EXT-09 maturité 100 blocs
#[test]
fn ext09_coinbase_maturity_boundaries() {
    assert_eq!(COINBASE_MATURITY, 100);
    assert!(!is_mature(1_000, 1_099));
    assert!(is_mature(1_000, 1_100));
    assert!(!is_mature(1_000, 999));
}

// Comptabilité : l'émission du moteur suit exactement le calendrier après activation
#[test]
fn ext02b_engine_issued_follows_schedule_after_activation() {
    let st = base();
    assert_eq!(st.issued(), HISTORICAL_SUPPLY);
    let mut s = st.clone();
    for blk in branch(&st, 3, 20) { s.apply_block(&blk, NOW).unwrap(); }
    assert_eq!(s.height(), HISTORICAL_HEIGHT + 3);
    assert_eq!(s.issued(), supply_at(s.height()));
}
