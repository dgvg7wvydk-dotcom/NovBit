//! Claude — mesures de performance et tests complémentaires de l'index UTXO 01.
//! Deux niveaux distincts :
//!  * chemin RÉEL complet (ConsensusState miné -> from_state -> encode -> anchor -> read_anchored) ;
//!  * format d'index à grande échelle (1 000 / 10 000 / 100 000 sorties) : octets canoniques
//!    synthétiques + ancre recalculée (domaine public du format), décodés par read_anchored.
//!    Ce second niveau mesure le FORMAT et l'INDEX, pas la construction d'un état de consensus.
use novbit_bulletproofs::block::{Block, Coinbase};
use novbit_bulletproofs::consensus::{valid_work, ConsensusState};
use novbit_bulletproofs::crypto::{create_output, generate_key, public_key, random_blinding};
use novbit_bulletproofs::money::reward;
use novbit_core_bridge::utxo_index_candidate::*;
use sha2::{Digest, Sha256};
use std::time::Instant;

const NOW: u64 = u64::MAX / 2;
fn big() -> IndexLimits { IndexLimits { known: 1 << 22, unspent: 1 << 22, bytes: 1 << 30 } }

fn rss_kb(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status").ok().and_then(|s| s.lines().find(|l| l.starts_with(field))
        .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())).unwrap_or(0)
}
fn h(seed: u64, tag: u8) -> [u8; 32] {
    let mut x = Sha256::new(); x.update([tag]); x.update(seed.to_le_bytes()); x.finalize().into()
}

// Port 2b (B-02) : (magic, domaine, taille d'enregistrement) du profil compile, ecrits en dur.
const FORMAT: (&[u8; 8], &[u8], usize) = if cfg!(feature = "preuves_agregees") {
    (b"NOVBUTA1", b"NOVBIT-LOCAL-UTXO-INDEX-AGREG01-V1\0", 105)
} else if cfg!(feature = "testnet_prive") {
    (b"NOVBUTD1", b"NOVBIT-LOCAL-UTXO-INDEX-DOMAINE01-V1\0", 137)
} else {
    (b"NOVBUTX1", b"NOVBIT-LOCAL-UTXO-INDEX-V1\0", 137)
};
const REC: usize = FORMAT.2;

/// Octets canoniques pour `n` sorties non dépensées (+ n/4 dépensées connues).
fn synthetic(n: u64, ctx: &IndexContext) -> Vec<u8> {
    let spent = n / 4;
    let mut known: Vec<[u8; 32]> = (0..n + spent).map(|i| h(i, 1)).collect(); known.sort();
    let mut unspent: Vec<[u8; 32]> = known.iter().copied().step_by(1).take((n + spent) as usize).collect();
    // garder n identifiants pour les non dépensés (les premiers dans l'ordre trié, déterministe)
    unspent.truncate(n as usize);
    let mut out = Vec::new();
    out.extend_from_slice(FORMAT.0);
    out.extend_from_slice(&ctx.chain_id); out.extend_from_slice(&ctx.height.to_le_bytes());
    out.extend_from_slice(&ctx.tip); out.extend_from_slice(&ctx.timestamp.to_le_bytes());
    out.extend_from_slice(&ctx.work); out.extend_from_slice(&ctx.issued.to_le_bytes());
    out.extend_from_slice(&ctx.next_bits.to_le_bytes());
    out.extend_from_slice(&(known.len() as u64).to_le_bytes()); out.extend_from_slice(&(unspent.len() as u64).to_le_bytes());
    for id in &known { out.extend_from_slice(id); }
    for (i, id) in unspent.iter().enumerate() {
        out.extend_from_slice(id); out.extend_from_slice(&h(i as u64 % 997, 2)); // 997 propriétaires
        out.extend_from_slice(&h(i as u64, 3));
        #[cfg(not(feature = "preuves_agregees"))]
        out.extend_from_slice(&h(i as u64, 4));
        if i % 3 == 0 { out.push(1); out.extend_from_slice(&(1 + (i as u64 % ctx.height)).to_le_bytes()); }
        else { out.push(0); out.extend_from_slice(&0u64.to_le_bytes()); }
    }
    out
}
fn anchor_of(bytes: &[u8], ctx: IndexContext) -> IndexAnchor {
    let mut d = Sha256::new(); d.update(FORMAT.1); d.update(bytes);
    IndexAnchor { context: ctx, digest: d.finalize().into() }
}
fn ctx() -> IndexContext {
    IndexContext { chain_id: [7; 32], height: 500_000, tip: [8; 32], timestamp: 1_800_000_000, work: [1; 40], issued: 1, next_bits: 0x1d00ffff }
}

/// Lancé une fois par taille, dans un processus séparé (mémoire isolée) :
/// NOVBIT_UTXO_PERF=N cargo test ... perf_child -- --ignored --nocapture
#[test]
#[ignore]
fn perf_child() {
    let n: u64 = std::env::var("NOVBIT_UTXO_PERF").expect("NOVBIT_UTXO_PERF").parse().unwrap();
    let c = ctx();
    let rss0 = rss_kb("VmRSS:");
    let t = Instant::now(); let bytes = synthetic(n, &c); let t_gen = t.elapsed();
    let a = anchor_of(&bytes, c);
    let rss1 = rss_kb("VmRSS:");
    let t = Instant::now(); let idx = UtxoIndex::read_anchored(bytes.as_slice(), &a, big()).unwrap(); let t_read = t.elapsed();
    let rss2 = rss_kb("VmRSS:");
    let t = Instant::now(); let again = idx.encode(big()).unwrap(); let t_enc = t.elapsed();
    assert_eq!(again, bytes, "aller-retour non déterministe");
    let t = Instant::now(); let a2 = idx.anchor(big()).unwrap(); let t_anchor = t.elapsed();
    assert_eq!(a2, a);
    // consultations
    let probe = h(0, 2);
    let t = Instant::now(); let mut hits = 0usize; for _ in 0..1000 { hits += idx.ids_for_owner(&probe).len(); } let t_owner = t.elapsed();
    assert_eq!(idx.unspent_count() as u64, n);
    assert_eq!(idx.known_count() as u64, n + n / 4);
    println!("PERF sorties={n} connues={} octets={} generation={:?} lecture_ancree={:?} reencodage={:?} ancre={:?} 1000_consultations_proprietaire={:?} ({hits}) \
              RSS_fichier_kio={} RSS_index_kio={} pic_kio={}",
             n + n / 4, bytes.len(), t_gen, t_read, t_enc, t_anchor, t_owner, rss1.saturating_sub(rss0), rss2.saturating_sub(rss1), rss_kb("VmHWM:"));
}

// ------------------------------------------------------------------ chemin réel + falsifications
fn base() -> ConsensusState { ConsensusState::experimental_reference([97; 32], 100_000).unwrap() }
fn mine(st: &ConsensusState) -> Block {
    let mut b = Block::new(st.height() + 1, st.tip(), st.timestamp() + 600, st.next_bits());
    let k = generate_key(); let bl = random_blinding();
    b.coinbase = Some(Coinbase { id: [0; 32], output: create_output(public_key(&k), reward(b.height), &bl).unwrap(), range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(b.height), &bl)]).unwrap(), blinding: bl.to_bytes() });
    b.seal().unwrap();
    for n in 0..10_000_000u64 { b.nonce = n; b.hash = b.calculate_hash().unwrap(); if valid_work(&b.hash, b.bits) { return b; } }
    panic!()
}

#[test]
fn real_path_mined_state_timing_and_every_byte_flip_refused() {
    let mut st = base();
    let t = Instant::now();
    for _ in 0..120 { let b = mine(&st); st.apply_block(&b, NOW).unwrap(); }
    let t_chain = t.elapsed();
    let lim = IndexLimits { known: 1000, unspent: 1000, bytes: 1 << 20 };
    let t = Instant::now(); let idx = UtxoIndex::from_state(&st, [5; 32], lim).unwrap(); let t_build = t.elapsed();
    let bytes = idx.encode(lim).unwrap(); let a = idx.anchor(lim).unwrap();
    assert_eq!(idx.unspent_count(), 120);
    // maturité : la première récompense (hauteur 94) est mûre au bloc suivant 214 ? 214-94 = 120 >= 100
    let first = st.ledger().unspent_outputs().find(|o| st.coinbase_created_height(&o.id) == Some(94)).unwrap().id;
    assert_eq!(idx.maturity_for_next_block(&first), Some(Maturity::Mature));
    let last = st.ledger().unspent_outputs().find(|o| st.coinbase_created_height(&o.id) == Some(st.height())).unwrap().id;
    assert_eq!(idx.maturity_for_next_block(&last), Some(Maturity::Immature));
    // chaque octet modifié est refusé (ancre indépendante)
    for i in 0..bytes.len() {
        let mut bad = bytes.clone(); bad[i] ^= 1;
        assert!(UtxoIndex::read_anchored(bad.as_slice(), &a, lim).is_err(), "octet {i}");
    }
    // troncatures et octet en trop
    for cut in [0, 1, 100, bytes.len() - 1] { assert!(UtxoIndex::read_anchored(&bytes[..cut], &a, lim).is_err()); }
    let mut longer = bytes.clone(); longer.push(0); assert!(UtxoIndex::read_anchored(longer.as_slice(), &a, lim).is_err());
    println!("REEL 120 blocs mines+appliques={t_chain:?} from_state={t_build:?} octets={}", bytes.len());
}

#[test]
fn forged_but_reanchored_bytes_with_broken_invariants_refused() {
    // Même si un attaquant recalcule l'ancre (ancre non indépendante), les invariants structurels tiennent.
    let c = ctx();
    let good = synthetic(50, &c);
    let a = anchor_of(&good, c);
    assert!(UtxoIndex::read_anchored(good.as_slice(), &a, big()).is_ok());
    let hdr = 8 + 32 + 8 + 32 + 8 + 40 + 8 + 4;
    let nk = u64::from_le_bytes(good[hdr..hdr + 8].try_into().unwrap()) as usize;
    let rec0 = hdr + 16 + nk * 32;
    let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
        ("sortie non connue", Box::new(move |b: &mut Vec<u8>| { b[rec0] ^= 0xff; })),
        ("coinbase au-delà de la hauteur", Box::new(move |b: &mut Vec<u8>| { b[rec0 + REC - 9] = 1; b[rec0 + REC - 8..rec0 + REC].copy_from_slice(&(10_000_000u64).to_le_bytes()); })),
        ("drapeau inconnu", Box::new(move |b: &mut Vec<u8>| { b[rec0 + REC - 9] = 2; })),
        ("connus non triés", Box::new(move |b: &mut Vec<u8>| { let (x, y) = (hdr + 16, hdr + 48); let t: Vec<u8> = b[x..x + 32].to_vec(); b.copy_within(y..y + 32, x); b[y..y + 32].copy_from_slice(&t); })),
        ("compteur forgé", Box::new(move |b: &mut Vec<u8>| { b[hdr..hdr + 8].copy_from_slice(&(nk as u64 + 1).to_le_bytes()); })),
        ("propriétaire nul", Box::new(move |b: &mut Vec<u8>| { for x in &mut b[rec0 + 32..rec0 + 64] { *x = 0; } })),
    ];
    for (name, f) in cases {
        let mut b = good.clone(); f(&mut b);
        let ra = anchor_of(&b, c);
        assert!(UtxoIndex::read_anchored(b.as_slice(), &ra, big()).is_err(), "{name} accepté");
    }
    // Compteurs énormes : refus avant toute allocation.
    let mut huge = good.clone(); huge[hdr..hdr + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(UtxoIndex::read_anchored(huge.as_slice(), &anchor_of(&huge, c), big()).err(), Some(IndexError::Limit));
}

/// Comble un trou révélé par la mutation U4 : une sortie dont l'ID n'est PAS dans les ID connus,
/// mais qui respecte l'ordre de tri (donc le seul contrôle qui la refuse est l'appartenance).
#[test]
fn unknown_unspent_id_keeping_sort_order_refused_even_reanchored() {
    let c = ctx();
    let good = synthetic(50, &c);
    let hdr = 8 + 32 + 8 + 32 + 8 + 40 + 8 + 4;
    let nk = u64::from_le_bytes(good[hdr..hdr + 8].try_into().unwrap()) as usize;
    let known: Vec<[u8; 32]> = (0..nk).map(|i| good[hdr + 16 + 32 * i..hdr + 48 + 32 * i].try_into().unwrap()).collect();
    let rec = |i: usize| hdr + 16 + nk * 32 + i * REC;
    let r0: [u8; 32] = good[rec(0)..rec(0) + 32].try_into().unwrap();
    let r1: [u8; 32] = good[rec(1)..rec(1) + 32].try_into().unwrap();
    // nouvel ID strictement entre r0 et r1, absent des connus
    let mut forged = r0; forged[31] = forged[31].wrapping_add(1);
    assert!(forged > r0 && forged < r1 && !known.contains(&forged), "construction du cas");
    let mut b = good.clone(); b[rec(0)..rec(0) + 32].copy_from_slice(&forged);
    assert_eq!(UtxoIndex::read_anchored(b.as_slice(), &anchor_of(&b, c), big()).err(), Some(IndexError::Invariant));
}

/// Comble le trou révélé par la mutation U9 : encodage non canonique (sorties permutées), ancre recalculée.
#[test]
fn swapped_unspent_records_non_canonical_refused_even_reanchored() {
    let c = ctx();
    let good = synthetic(50, &c);
    let hdr = 8 + 32 + 8 + 32 + 8 + 40 + 8 + 4;
    let nk = u64::from_le_bytes(good[hdr..hdr + 8].try_into().unwrap()) as usize;
    let r0 = hdr + 16 + nk * 32;
    let mut b = good.clone();
    let first: Vec<u8> = b[r0..r0 + REC].to_vec();
    b.copy_within(r0 + REC..r0 + 2 * REC, r0);
    b[r0 + REC..r0 + 2 * REC].copy_from_slice(&first);
    assert_eq!(UtxoIndex::read_anchored(b.as_slice(), &anchor_of(&b, c), big()).err(), Some(IndexError::Format));
}
