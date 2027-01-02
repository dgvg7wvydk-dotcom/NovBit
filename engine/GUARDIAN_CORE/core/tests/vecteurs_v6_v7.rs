//! Vecteurs de reference AGREG01 V6 (bloc normal) et V7 (bloc ancre). CANDIDATS : ils ne deviennent
//! immuables qu'au gel du format, decide par le fondateur apres l'etude strategique et l'audit.
//! Les deux preuves du fichier sont authentiques et fixes ; tout le reste est deterministe.
//! Recalcul independant (sans Rust) : AUDIT_CLAUDE/verifier_vecteurs_v6_v7.py
#![cfg(feature = "preuves_agregees")]
#![cfg(not(feature = "hybride01"))] // ecrit pour les montants caches ; le profil HYBRIDE01 a ses propres tests
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::SigningKey;
use novbit_bulletproofs::{
    block::{Block, Coinbase}, block_codec_r1c11a::{decode_block, encode_block}, consensus::valid_work,
    crypto::{create_output, prove_range, sha256}, difficulty::INITIAL_COMPACT, money::reward,
    transaction::{ResolvedInput, SignedTransaction, verify_outputs},
    transaction_intent::{Id, TransactionIntent, NETWORK, VERSION},
};
use std::collections::BTreeMap;

const FICHIER: &str = include_str!("data/vecteurs_v6_v7.txt");
fn sk(n: u8) -> SigningKey { SigningKey::from_bytes(&[n; 32]) }
fn pk(n: u8) -> Id { sk(n).verifying_key().to_bytes() }
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

fn calcule(preuve_tx: Vec<u8>, preuve_cb: Vec<u8>) -> (BTreeMap<String, String>, SignedTransaction, Vec<Block>) {
    let mut v = BTreeMap::new();
    let mut put = |k: &str, b: &[u8]| { v.insert(k.to_string(), hex(b)); };
    let mut tx = SignedTransaction::new(TransactionIntent {
        network: NETWORK.to_vec(), version: VERSION, inputs: vec![[21; 32], [22; 32]],
        outputs: vec![create_output(pk(19), 37, &Scalar::from(7u64)).unwrap(), create_output(pk(20), 5, &Scalar::from(8u64)).unwrap()],
        range_proof: preuve_tx, fee: 100,
    }).unwrap();
    tx.sign(&[&sk(17), &sk(18)]).unwrap();
    put("preuve_tx", &tx.intent.range_proof); put("preuve_coinbase", &preuve_cb);
    put("engagement_0", &tx.intent.outputs[0].commitment); put("engagement_1", &tx.intent.outputs[1].commitment);
    put("intent_canonique", &tx.intent.canonical_bytes().unwrap()); put("intent_id", &tx.intent.intent_id().unwrap());
    put("output_id_0", &tx.output_ids[0]); put("output_id_1", &tx.output_ids[1]);
    put("octets_signes", &tx.signing_bytes().unwrap());
    put("signature_0", &tx.signatures[0].to_bytes()); put("signature_1", &tx.signatures[1].to_bytes());
    let mut blocs = Vec::new();
    for (nom, ancre) in [("v6", false), ("v7", true)] {
        let mut b = Block::new(94, [7; 32], 200_000, INITIAL_COMPACT);
        b.transactions.push(tx.clone());
        b.coinbase = Some(Coinbase { id: [0; 32], output: create_output(pk(40), reward(94) + 100, &Scalar::from(9u64)).unwrap(),
            range_proof: preuve_cb.clone(), blinding: Scalar::from(9u64).to_bytes() });
        if ancre { b.enable_anchors().unwrap(); b.add_anchor([11; 32]).unwrap(); b.add_anchor([12; 32]).unwrap(); }
        b.seal().unwrap();
        for n in 0..1_000_000u64 { b.nonce = n; b.hash = b.calculate_hash().unwrap(); if valid_work(&b.hash, b.bits) { break; } }
        let cb = b.coinbase.as_ref().unwrap();
        put("engagement_coinbase", &cb.output.commitment);
        put(&format!("{nom}_coinbase_id"), &cb.id); put(&format!("{nom}_racine_merkle"), &b.merkle_root().unwrap());
        put(&format!("{nom}_entete"), &b.header().unwrap().to_bytes()); put(&format!("{nom}_hash"), &b.hash);
        put(&format!("{nom}_canonique_sha256"), &sha256(&b.canonical_bytes().unwrap()));
        put(&format!("{nom}_bloc_encode"), &encode_block(&b).unwrap());
        blocs.push(b);
    }
    (v, tx, blocs)
}
fn lu() -> BTreeMap<String, String> {
    FICHIER.lines().filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| { let (k, v) = l.split_once(" = ").unwrap(); (k.to_string(), v.to_string()) }).collect()
}
#[test]
fn vecteurs_v6_v7_identiques_et_preuves_authentiques() {
    let attendu = lu();
    let (v, tx, blocs) = calcule(unhex(&attendu["preuve_tx"]), unhex(&attendu["preuve_coinbase"]));
    assert_eq!(v, attendu);
    // Preuves reellement valides, et liees a ces engagements.
    let entrees = [ResolvedInput { id: [21; 32], owner: pk(17) }, ResolvedInput { id: [22; 32], owner: pk(18) }];
    tx.verify(&entrees).unwrap();
    let mut faux = tx.intent.range_proof.clone(); faux[200] ^= 1;
    assert!(verify_outputs(&tx.intent.outputs, &faux).is_err());
    for (nom, b) in ["v6", "v7"].iter().zip(&blocs) {
        b.verify_coinbase(reward(94) + 100).unwrap();
        let octets = unhex(&attendu[&format!("{nom}_bloc_encode")]);
        let d = decode_block(&octets).unwrap();
        assert_eq!(d.version, if *nom == "v6" { 6 } else { 7 });
        assert_eq!(d.canonical_bytes().unwrap(), b.canonical_bytes().unwrap()); assert_eq!(d.hash, b.hash);
        assert_eq!(encode_block(&d).unwrap(), octets);
    }
}
/// Utilise une seule fois pour creer le fichier ; ne l'ecrase jamais : il imprime.
#[test]
#[ignore]
fn imprime_de_nouveaux_vecteurs() {
    let a = prove_range(&[(37, &Scalar::from(7u64)), (5, &Scalar::from(8u64))]).unwrap();
    let b = prove_range(&[(reward(94) + 100, &Scalar::from(9u64))]).unwrap();
    for (k, v) in calcule(a, b).0 { println!("VECTEUR {k} = {v}"); }
}
