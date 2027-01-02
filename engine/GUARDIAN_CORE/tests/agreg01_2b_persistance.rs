//! AGREG01 2b (B-02) : redemarrage, reorganisation, retour arriere et index avec de VRAIES
//! transactions a preuve partagee. Rien n'est restaure depuis une empreinte : tout est rejoue.
#![cfg(all(unix, feature = "preuves_agregees"))]
use novbit_bulletproofs::{
    block::{Block, Coinbase}, consensus::{valid_work, ConsensusState},
    crypto::{create_output, generate_key, prove_range, public_key, random_blinding, Scalar},
    money::{reward, UNIT}, transaction::SignedTransaction,
    transaction_intent::{Id, TransactionIntent, NETWORK, VERSION},
};
use novbit_core_bridge::{
    chain_block_journal_candidate::Limits,
    chain_reorg_journal_candidate::{ActivationAnchor, ForkLimits, PersistentForkChoice},
    utxo_index_candidate::{IndexError, IndexLimits, UtxoIndex},
};
use ed25519_dalek::SigningKey;
use std::{fs, path::{Path, PathBuf}};

const NOW: u64 = 10_000_000;
const CHAIN: Id = [31; 32];
const FL: ForkLimits = ForkLimits { root_entries: 64, generations: 16, branch: Limits { entries: 300, blocks: 140, bytes: 8 * 1024 * 1024 } };
const IL: IndexLimits = IndexLimits { known: 1000, unspent: 1000, bytes: 1_000_000 };

fn base() -> ConsensusState { ConsensusState::experimental_reference([77; 32], 100_000).unwrap() }
fn add(s: &mut ConsensusState, v: &mut Vec<Block>, owner: Id, blind: &Scalar, txs: Vec<SignedTransaction>) -> Id {
    let mut b = Block::new(s.height() + 1, s.tip(), s.timestamp() + 600, s.next_bits());
    let amount = reward(b.height) + txs.iter().map(|t| t.intent.fee).sum::<u64>();
    b.transactions = txs;
    b.coinbase = Some(Coinbase { id: [0; 32], output: create_output(owner, amount, blind).unwrap(),
        range_proof: prove_range(&[(amount, blind)]).unwrap(), blinding: blind.to_bytes() });
    b.seal().unwrap();
    for n in 0..1_000_000u64 { b.nonce = n; b.hash = b.calculate_hash().unwrap(); if valid_work(&b.hash, b.bits) { break; } }
    s.apply_block(&b, NOW).unwrap();
    let id = b.coinbase.as_ref().unwrap().id; v.push(b); id
}
fn filler(s: &mut ConsensusState, v: &mut Vec<Block>) { add(s, v, public_key(&generate_key()), &random_blinding(), vec![]); }
fn pay(key: &SigningKey, input: Id, outs: &[(Id, u64, Scalar)]) -> SignedTransaction {
    let open: Vec<(u64, &Scalar)> = outs.iter().map(|(_, a, b)| (*a, b)).collect();
    let mut tx = SignedTransaction::new(TransactionIntent { network: NETWORK.to_vec(), version: VERSION, inputs: vec![input],
        outputs: outs.iter().map(|(o, a, b)| create_output(*o, *a, b).unwrap()).collect(),
        range_proof: prove_range(&open).unwrap(), fee: 0 }).unwrap();
    tx.sign(&[key]).unwrap(); tx
}
struct Dir(PathBuf);
impl Dir { fn new(n: &str) -> Self { let p = std::env::temp_dir().join(format!("novbit-2b-{n}-{}", std::process::id())); let _ = fs::remove_dir_all(&p); fs::create_dir(&p).unwrap(); Self(p) } }
impl Drop for Dir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
fn open(p: &Path, a: ActivationAnchor) -> PersistentForkChoice { PersistentForkChoice::open(p, &base(), a, NOW, FL).unwrap() }
fn replay(v: &[Block]) -> ConsensusState { let mut s = base(); for b in v { s.apply_block(b, NOW).unwrap(); } s }

#[test]
fn redemarrage_reorganisation_index_et_corruption() {
    let (alice, bob, carol) = (generate_key(), generate_key(), generate_key());
    let (a, b) = (random_blinding(), random_blinding());
    let mut s = base(); let mut common = Vec::new();
    let first = add(&mut s, &mut common, public_key(&alice), &a, vec![]);
    for _ in 0..99 { filler(&mut s, &mut common); }
    // Branche 1 : paiement a 2 sorties, puis depense d'une seule.
    let t1 = pay(&alice, first, &[(public_key(&bob), 30 * UNIT, b), (public_key(&alice), 20 * UNIT, a - b)]);
    let ids = t1.output_ids.clone();
    let (mut s1, mut b1) = (s.clone(), common.clone());
    let m = public_key(&generate_key());
    add(&mut s1, &mut b1, m, &random_blinding(), vec![t1]);
    add(&mut s1, &mut b1, m, &random_blinding(), vec![pay(&bob, ids[0], &[(public_key(&carol), 30 * UNIT, b)])]);
    let d = Dir::new("reorg");
    let mut fork = open(&d.0, ActivationAnchor::from_trusted_base(&base()));
    fork.consider_branch(&b1, NOW).unwrap();
    assert_eq!(fork.state().unwrap(), &s1);
    let anchor1 = fork.anchor().unwrap();
    let idx1 = UtxoIndex::from_state(fork.state().unwrap(), CHAIN, IL).unwrap();
    let (cache1, ia1) = (idx1.encode(IL).unwrap(), idx1.anchor(IL).unwrap());
    drop(fork);
    // Redemarrage : etat issu du rejeu, egal au bit pres ; index reconstruit identique au cache.
    let mut fork = open(&d.0, anchor1);
    assert_eq!(fork.state().unwrap(), &s1);
    assert_eq!(UtxoIndex::decode_anchored(&cache1, &ia1, IL).unwrap(), UtxoIndex::from_state(fork.state().unwrap(), CHAIN, IL).unwrap());
    // Branche 2 plus longue depuis l'ancetre commun : la meme entree part ailleurs.
    let (mut s2, mut b2) = (s.clone(), common.clone());
    let t = pay(&alice, first, &[(public_key(&carol), 50 * UNIT, a)]); let only = t.output_ids[0];
    add(&mut s2, &mut b2, m, &random_blinding(), vec![t]);
    for _ in 0..2 { filler(&mut s2, &mut b2); }
    fork.consider_branch(&b2, NOW).unwrap();
    let st = fork.state().unwrap();
    assert_eq!(st, &s2); assert_eq!(st, &replay(&b2));
    assert!(st.ledger().contains(&only)); // retour arriere complet de la branche 1
    for id in &ids { assert!(!st.ledger().was_created(id)); }
    let anchor2 = fork.anchor().unwrap(); assert_ne!(anchor1, anchor2);
    // Le cache d'avant la reorganisation est perime : refuse avec l'ancre courante.
    let i2 = UtxoIndex::from_state(st, CHAIN, IL).unwrap();
    assert_eq!(UtxoIndex::decode_anchored(&cache1, &i2.anchor(IL).unwrap(), IL), Err(IndexError::Identity));
    drop(fork);
    assert_eq!(open(&d.0, anchor2).state().unwrap(), &s2);
    // Corruption d'un octet de preuve partagee dans un bloc persiste : reouverture refusee.
    let mut touched = 0;
    for e in walk(&d.0) {
        let mut bytes = fs::read(&e).unwrap();
        let proof = &b2[100].transactions[0].intent.range_proof;
        if let Some(at) = bytes.windows(64).position(|w| w == &proof[..64]) {
            let good = bytes.clone(); bytes[at + 300] ^= 1; fs::write(&e, &bytes).unwrap();
            assert!(PersistentForkChoice::open(&d.0, &base(), anchor2, NOW, FL).is_err());
            fs::write(&e, &good).unwrap(); touched += 1;
        }
    }
    assert_eq!(touched, 1);
    assert_eq!(open(&d.0, anchor2).state().unwrap(), &s2);
}
fn walk(p: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for e in fs::read_dir(p).unwrap() { let e = e.unwrap().path(); if e.is_dir() { v.extend(walk(&e)) } else { v.push(e) } } v
}
