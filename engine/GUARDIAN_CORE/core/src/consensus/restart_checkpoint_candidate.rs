//! Test-only experiment. A digest is NOT a source of consensus authority.
//! Both anchors must come from an independently trusted, rollback-resistant
//! source. This module cannot establish that trust or persist the anchors.
use super::*;
use crate::ledger::StoredOutput;
use crate::{money::HISTORICAL_HEIGHT, transaction_intent::{IntentOutput, LOWER_PROOF_LEN, UPPER_PROOF_LEN}};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

// Un couple magic/domaine par profil : un etat vide, de meme taille partout, est refuse lui aussi.
#[cfg(not(feature = "testnet_prive"))]
const PROFILE: usize = 0;
#[cfg(all(feature = "testnet_prive", not(feature = "preuves_agregees")))]
const PROFILE: usize = 1;
#[cfg(feature = "preuves_agregees")]
const PROFILE: usize = 2;
const PROFILES: [(&[u8; 8], &[u8]); 3] = [
    (b"NOVBRST1", b"NOVBIT-RESTART-LAB-V1\0"), // defaut : inchange
    (b"NOVBRSD1", b"NOVBIT-RESTART-LAB-DOMAINE01-V1\0"),
    (b"NOVBRSA1", b"NOVBIT-RESTART-LAB-AGREG01-V1\0"),
];
const MAGIC: &[u8; 8] = PROFILES[PROFILE].0;
const HEADER: usize = 172;
const RECORD: usize = 32 * 3 + LOWER_PROOF_LEN + UPPER_PROOF_LEN + 9;

#[derive(Clone, Copy)]
struct Limits { bytes: usize, known: usize, unspent: usize, suffix: usize }
const LIMITS: Limits = Limits { bytes: 2_000_000, known: 1000, unspent: 1000, suffix: 200 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Anchor {
    chain: Id, height: u64, tip: Id, digest: Id,
    // AGREG01 : une UTXO n'a plus de preuve individuelle. Le digest seul ne suffit donc jamais :
    // l'ancre doit etre signee par l'operateur qui a valide l'etat, cle epinglee hors du fichier.
    #[cfg(feature = "preuves_agregees")]
    seal: [u8; 64],
}
#[derive(Clone, Copy)]
struct ExpectedTip { chain: Id, height: u64, tip: Id }

fn digest(bytes: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(PROFILES[PROFILE].1);
    #[cfg(feature = "testnet_prive")]
    h.update(crate::block::network_id(crate::transaction_intent::NETWORK));
    h.update(bytes);
    h.finalize().into()
}
#[cfg(feature = "preuves_agregees")]
const SEAL_CONTEXT: &[u8] = b"NOVBIT-AGREG01-CHECKPOINT-SEAL";
#[cfg(feature = "preuves_agregees")]
fn seal_message(chain: &Id, height: u64, tip: &Id, digest: &Id) -> Vec<u8> {
    let mut m = crate::block::network_id(crate::transaction_intent::NETWORK).to_vec();
    m.extend_from_slice(chain);
    m.extend_from_slice(&height.to_be_bytes());
    m.extend_from_slice(tip);
    m.extend_from_slice(digest);
    m
}
// Cle d'operateur FICTIVE de laboratoire, propre a chaque execution des tests.
#[cfg(feature = "preuves_agregees")]
fn operator() -> &'static ed25519_dalek::SigningKey {
    static K: OnceLock<ed25519_dalek::SigningKey> = OnceLock::new();
    K.get_or_init(generate_key)
}
fn make_anchor(chain: Id, height: u64, tip: Id, digest: Id) -> Anchor {
    Anchor {
        chain, height, tip, digest,
        #[cfg(feature = "preuves_agregees")]
        seal: crate::crypto::sign_message(operator(), SEAL_CONTEXT, &seal_message(&chain, height, &tip, &digest)).unwrap(),
    }
}
fn size(known: usize, unspent: usize, limits: Limits) -> Result<usize, &'static str> {
    if known > limits.known || unspent > limits.unspent || unspent > known {
        return Err("checkpoint count limit");
    }
    let n = known.checked_mul(32).and_then(|v| v.checked_add(HEADER))
        .and_then(|v| unspent.checked_mul(RECORD).and_then(|u| v.checked_add(u)))
        .ok_or("checkpoint size overflow")?;
    if n > limits.bytes { return Err("checkpoint byte limit"); }
    Ok(n)
}
fn put64(out: &mut Vec<u8>, v: u64) { out.extend_from_slice(&v.to_be_bytes()); }
fn encode(state: &ConsensusState, chain: Id, limits: Limits) -> Result<(Vec<u8>, Anchor), &'static str> {
    if chain == [0; 32] { return Err("zero chain"); }
    let n = size(state.ledger.known_count(), state.ledger.unspent_count(), limits)?;
    let mut out = Vec::new();
    out.try_reserve_exact(n).map_err(|_| "checkpoint allocation")?;
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&chain);
    put64(&mut out, state.height());
    out.extend_from_slice(&state.tip());
    put64(&mut out, state.timestamp());
    out.extend_from_slice(&state.work().to_be_bytes());
    put64(&mut out, state.issued());
    out.extend_from_slice(&state.next_bits().to_be_bytes());
    put64(&mut out, state.difficulty.window_start());
    put64(&mut out, state.difficulty.window_blocks());
    put64(&mut out, state.ledger.known_count() as u64);
    put64(&mut out, state.ledger.unspent_count() as u64);
    let mut known: Vec<_> = state.ledger.known_output_ids().copied().collect();
    known.sort_unstable();
    for id in known { out.extend_from_slice(&id); }
    let mut unspent: Vec<_> = state.ledger.unspent_outputs().collect();
    unspent.sort_unstable_by_key(|s| s.id);
    for s in unspent {
        if s.output.lower_proof.len() != LOWER_PROOF_LEN || s.output.upper_proof.len() != UPPER_PROOF_LEN {
            return Err("invalid proof length");
        }
        out.extend_from_slice(&s.id);
        out.extend_from_slice(&s.output.owner);
        out.extend_from_slice(&s.output.commitment);
        out.extend_from_slice(&s.output.lower_proof);
        out.extend_from_slice(&s.output.upper_proof);
        match state.coinbase_created_height(&s.id) {
            Some(height) => { out.push(1); put64(&mut out, height); }
            None => { out.push(0); put64(&mut out, 0); }
        }
    }
    if out.len() != n { return Err("checkpoint size mismatch"); }
    let anchor = make_anchor(chain, state.height(), state.tip(), digest(&out));
    Ok((out, anchor))
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], &'static str> {
        let head = self.0.get(..N).ok_or("truncated checkpoint")?;
        let bytes = head.try_into().map_err(|_| "checkpoint field")?;
        self.0 = &self.0[N..];
        Ok(bytes)
    }
    fn u64(&mut self) -> Result<u64, &'static str> { Ok(u64::from_be_bytes(self.take()?)) }
    fn u32(&mut self) -> Result<u32, &'static str> { Ok(u32::from_be_bytes(self.take()?)) }
    fn count(&mut self) -> Result<usize, &'static str> {
        usize::try_from(self.u64()?).map_err(|_| "checkpoint count overflow")
    }
}

// Private, test-only. Never create an anchor from an untrusted checkpoint.
fn restore(bytes: &[u8], anchor: &Anchor, limits: Limits) -> Result<ConsensusState, &'static str> {
    if bytes.len() > limits.bytes || bytes.len() < HEADER { return Err("checkpoint byte limit"); }
    if digest(bytes) != anchor.digest { return Err("checkpoint digest mismatch"); }
    #[cfg(feature = "preuves_agregees")]
    if !crate::crypto::verify_message(&public_key(operator()), SEAL_CONTEXT,
        &seal_message(&anchor.chain, anchor.height, &anchor.tip, &anchor.digest), &anchor.seal)
    { return Err("checkpoint anchor not authenticated"); }
    let mut r = Reader(bytes);
    if r.take::<8>()? != *MAGIC { return Err("checkpoint version"); }
    let chain: Id = r.take()?;
    let height = r.u64()?;
    let tip: Id = r.take()?;
    if chain == [0;32] || tip == [0;32] || chain != anchor.chain || height != anchor.height || tip != anchor.tip {
        return Err("checkpoint anchor mismatch");
    }
    let timestamp = r.u64()?;
    let work = Work320::from_be_bytes(r.take()?);
    let issued = r.u64()?;
    let bits = r.u32()?;
    let window_start = r.u64()?;
    let window_blocks = r.u64()?;
    let kc = r.count()?;
    let uc = r.count()?;
    if size(kc, uc, limits)? != bytes.len() { return Err("checkpoint size mismatch"); }
    let monetary = MonetaryState::restart_lab_from_parts(height, issued)?;
    let difficulty = DifficultyState::restart_lab_from_parts(height, bits, timestamp, window_start, window_blocks)?;
    if height == HISTORICAL_HEIGHT {
        if work != Work320::ZERO || kc != 0 || uc != 0 { return Err("nonempty reference"); }
    } else {
        // Initial PoW limit yields work >= 256 per block.
        let min_work = Work320::from_u128(u128::from(height-HISTORICAL_HEIGHT)*256);
        if work < min_work { return Err("checkpoint work too low"); }
    }
    let mut known = HashSet::new();
    known.try_reserve(kc).map_err(|_| "known allocation")?;
    let mut prev = [0;32];
    for _ in 0..kc {
        let id: Id = r.take()?;
        if id <= prev || !known.insert(id) { return Err("known id order"); }
        prev = id;
    }
    let mut unspent = HashMap::new();
    let mut coinbase_heights = HashMap::new();
    let mut coinbase_blocks = HashSet::new();
    unspent.try_reserve(uc).map_err(|_| "unspent allocation")?;
    coinbase_heights.try_reserve(uc).map_err(|_| "coinbase allocation")?;
    coinbase_blocks.try_reserve(uc).map_err(|_| "coinbase height allocation")?;
    prev = [0;32];
    for _ in 0..uc {
        let id: Id = r.take()?;
        if id <= prev || !known.contains(&id) { return Err("unspent id order or membership"); }
        prev = id;
        let output = IntentOutput {
            owner: r.take()?, commitment: r.take()?,
            lower_proof: r.take::<LOWER_PROOF_LEN>()?.to_vec(),
            upper_proof: r.take::<UPPER_PROOF_LEN>()?.to_vec(),
        };
        let [tag] = r.take::<1>()?;
        let created = r.u64()?;
        match tag {
            0 if created == 0 => {},
            1 if created > HISTORICAL_HEIGHT && created <= height => {
                if !coinbase_blocks.insert(created) { return Err("duplicate coinbase height"); }
                coinbase_heights.insert(id, created);
            },
            _ => return Err("checkpoint coinbase marker"),
        }
        unspent.insert(id, StoredOutput { id, output });
    }
    if !r.0.is_empty() { return Err("trailing checkpoint bytes"); }
    let ledger = Ledger::restart_lab_from_parts(known, unspent)?;
    Ok(ConsensusState { monetary, difficulty, ledger, coinbase_heights, tip, timestamp, work })
}

// Suffix must be complete, independently pinned and validated with canonical
// rules. 'now' is supplied by the replay operator, not inferred from the file.
// This accepts bounded, already-materialized blocks, not network input.
fn recover(
    bytes: &[u8], anchor: &Anchor, suffix: &[Block], expected: ExpectedTip, now: u64, limits: Limits,
) -> Result<ConsensusState, &'static str> {
    if expected.chain != anchor.chain || suffix.len() > limits.suffix
        || anchor.height.checked_add(suffix.len() as u64) != Some(expected.height)
    { return Err("suffix context or length"); }
    let mut state = restore(bytes, anchor, limits)?;
    if state.timestamp() > now.saturating_add(MAX_FUTURE_SECONDS) { return Err("future checkpoint"); }
    for block in suffix { state.apply_block(block, now)?; }
    if state.height() != expected.height || state.tip() != expected.tip { return Err("suffix tip mismatch"); }
    Ok(state)
}

use crate::{
    block::Coinbase, crypto::{create_output, generate_key, public_key, random_blinding},
    money::{reward, UNIT}, transaction::SignedTransaction,
    transaction_intent::{TransactionIntent, NETWORK, VERSION},
};
use std::sync::OnceLock;
const CHAIN: Id = [31;32];

fn reference() -> ConsensusState { ConsensusState::experimental_reference([93;32], 100_000).unwrap() }
fn mine(mut b: Block) -> Block {
    b.seal().unwrap();
    for nonce in 0..1_000_000 {
        b.nonce = nonce;
        b.hash = b.calculate_hash().unwrap();
        if valid_work(&b.hash, b.bits) { return b; }
    }
    panic!("bounded test mining exhausted");
}
fn template(s: &ConsensusState) -> Block {
    let owner = generate_key();
    let blind = random_blinding();
    // Exercise both a harder first adjustment and an easier later adjustment.
    let step = if s.height() < 103 { 540 } else if (193..203).contains(&s.height()) { 660 } else { 600 };
    let mut b = Block::new(s.height()+1, s.tip(), s.timestamp()+step, s.next_bits());
    b.coinbase = Some(Coinbase {
        id:[0;32], output:create_output(public_key(&owner), reward(b.height), &blind).unwrap(),
        range_proof: crate::crypto::prove_range(&[(reward(b.height), &blind)]).unwrap(),
        blinding:blind.to_bytes(),
    });
    b
}
fn append(s: &mut ConsensusState, b: Block) -> Block {
    let b = mine(b);
    s.apply_block(&b, b.timestamp).unwrap();
    b
}
struct Fixture {
    small: ConsensusState, immature: ConsensusState, mature: ConsensusState,
    spent: ConsensusState, final_state: ConsensusState,
    first_id: Id, new_id: Id, tail: Vec<Block>, all: Vec<Block>,
}
fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut s = reference();
        let key = generate_key();
        let blind = random_blinding();
        let mut b = template(&s);
        b.coinbase = Some(Coinbase {
            id:[0;32], output:create_output(public_key(&key), 50*UNIT, &blind).unwrap(),
            range_proof: crate::crypto::prove_range(&[(50*UNIT, &blind)]).unwrap(),
            blinding:blind.to_bytes(),
        });
        let mut all = vec![append(&mut s,b)];
        let first_id = all[0].coinbase.as_ref().unwrap().id;
        while s.height() < 96 { let b=template(&s); all.push(append(&mut s,b)); }
        let small=s.clone();
        while s.height() < 192 { let b=template(&s); all.push(append(&mut s,b)); }
        let immature=s.clone();
        let b=template(&s); all.push(append(&mut s,b));
        let mature=s.clone();
        let receiver=generate_key();
        let intent=TransactionIntent {
            network:NETWORK.to_vec(), version:VERSION, inputs:vec![first_id], range_proof: crate::crypto::prove_range(&[(50*UNIT, &blind)]).unwrap(), fee:0,
            outputs:vec![create_output(public_key(&receiver), 50*UNIT, &blind).unwrap()],
        };
        let mut tx=SignedTransaction::new(intent).unwrap();
        tx.sign(&[&key]).unwrap();
        let new_id=tx.output_ids[0];
        let mut b=template(&s);
        b.transactions.push(tx);
        let mut tail=vec![append(&mut s,b)];
        let spent=s.clone();
        // Cross the next difficulty adjustment in the suffix.
        while s.height()<204 { let b=template(&s); tail.push(append(&mut s,b)); }
        all.extend(tail.iter().cloned());
        Fixture { small, immature, mature, spent, final_state:s, first_id, new_id, tail, all }
    })
}
fn encoded(s: &ConsensusState) -> (Vec<u8>, Anchor) { encode(s, CHAIN, LIMITS).unwrap() }
fn expected(s: &ConsensusState) -> ExpectedTip { ExpectedTip { chain:CHAIN, height:s.height(), tip:s.tip() } }
fn reanchor_for_structure_test(bytes: &[u8], original: &Anchor) -> Anchor {
    // Deliberately artificial. This tests parsing only, not provenance.
    make_anchor(original.chain, original.height, original.tip, digest(bytes))
}
fn check_structural_rejection(bytes: &[u8], anchor: &Anchor) {
    assert!(restore(bytes, &reanchor_for_structure_test(bytes,anchor), LIMITS).is_err());
}
fn assert_roundtrip(s: &ConsensusState) {
    let (b,a)=encoded(s);
    assert_eq!(encoded(s),(b.clone(),a));
    assert_eq!(&restore(&b,&a,LIMITS).unwrap(),s);
}

#[test]
fn reference_roundtrip_without_importing_historical_funds() {
    let s=reference();
    let (b,a)=encoded(&s);
    assert_eq!(b.len(),HEADER);
    let r=restore(&b,&a,LIMITS).unwrap();
    assert_eq!(r,s);
    assert_eq!(r.issued(),4650*UNIT);
    assert_eq!(r.ledger().unspent_count(),0);
}
#[test]
fn deterministic_roundtrip_includes_nonempty_difficulty_window() {
    let f=fixture();
    assert_eq!(f.small.difficulty.window_blocks(),3);
    assert_roundtrip(&f.small);
}
#[test]
fn maturity_boundary_and_spent_ids_survive() {
    let f=fixture();
    for s in [&f.immature,&f.mature,&f.spent] {
        let (b,a)=encoded(s);
        let r=restore(&b,&a,LIMITS).unwrap();
        assert_eq!(&r,s);
        assert!(r.ledger().was_created(&f.first_id));
        match r.height() {
            192 => assert!(!is_mature(r.coinbase_created_height(&f.first_id).unwrap(),193)),
            193 => assert!(is_mature(r.coinbase_created_height(&f.first_id).unwrap(),194)),
            194 => {
                assert!(!r.ledger().contains(&f.first_id));
                assert!(r.coinbase_created_height(&f.first_id).is_none());
                assert!(r.ledger().contains(&f.new_id));
                assert!(r.coinbase_created_height(&f.new_id).is_none());
            },
            _ => panic!("unexpected height"),
        }
    }
}
#[test]
fn suffix_matches_full_consensus_replay_including_retarget() {
    let f=fixture();
    let (b,a)=encoded(&f.mature);
    let now=f.final_state.timestamp();
    let fast=recover(&b,&a,&f.tail,expected(&f.final_state),now,LIMITS).unwrap();
    let mut full=reference();
    for block in &f.all { full.apply_block(block,now).unwrap(); }
    assert_eq!(fast,full);
    assert_eq!(&fast,&f.final_state);
    assert_eq!(fast.difficulty.window_blocks(),1);
    assert_ne!(f.mature.next_bits(),INITIAL_COMPACT);
    assert_ne!(fast.next_bits(),f.mature.next_bits());
}
#[test]
fn corrupt_truncated_and_extended_checkpoint_refused() {
    let (b,a)=encoded(&fixture().small);
    for p in [0,8,40,48,80,88,128,136,140,148,156,164,b.len()-1] {
        let mut bad=b.clone();bad[p]^=1;
        assert!(restore(&bad,&a,LIMITS).is_err());
    }
    assert!(restore(&b[..b.len()-1],&a,LIMITS).is_err());
    let mut bad=b;bad.push(0);
    assert!(restore(&bad,&a,LIMITS).is_err());
    check_structural_rejection(&bad,&a);
}
#[test]
fn stale_and_wrong_network_anchor_refused() {
    let (b,a)=encoded(&reference());
    let (_,current)=encoded(&fixture().small);
    assert!(restore(&b,&current,LIMITS).is_err());
    assert!(restore(&b,&Anchor{chain:[32;32],..a},LIMITS).is_err());
    assert!(restore(&b,&Anchor{tip:[32;32],..a},LIMITS).is_err());
    assert!(restore(&b,&Anchor{height:94,..a},LIMITS).is_err());
    assert!(encode(&reference(),[0;32],LIMITS).is_err());
}
#[test]
fn oversized_input_and_count_budgets_rejected() {
    let (b,a)=encoded(&fixture().small);
    for limits in [Limits{bytes:b.len()-1,..LIMITS}, Limits{known:1,..LIMITS},
                   Limits{unspent:1,..LIMITS}] {
        assert!(restore(&b,&a,limits).is_err());
        assert!(encode(&fixture().small,CHAIN,limits).is_err());
    }
    let (mut b,a)=encoded(&reference());
    b[156..164].copy_from_slice(&u64::MAX.to_be_bytes());
    check_structural_rejection(&b,&a);
}
#[test]
fn duplicate_or_unsorted_known_ids_rejected() {
    let (b,a)=encoded(&fixture().small);
    let mut bad=b.clone();
    bad[HEADER+32..HEADER+64].copy_from_slice(&b[HEADER..HEADER+32]);
    check_structural_rejection(&bad,&a);
    let mut bad=b.clone();
    bad[HEADER..HEADER+32].copy_from_slice(&b[HEADER+32..HEADER+64]);
    bad[HEADER+32..HEADER+64].copy_from_slice(&b[HEADER..HEADER+32]);
    check_structural_rejection(&bad,&a);
}
#[test]
fn unknown_or_duplicate_unspent_ids_rejected() {
    let s=&fixture().small;
    let (b,a)=encoded(s);
    let start=HEADER+s.ledger().known_count()*32;
    let mut bad=b.clone();bad[start..start+32].fill(0);
    check_structural_rejection(&bad,&a);
    let mut bad=b.clone();
    bad[start+RECORD..start+RECORD+32].copy_from_slice(&b[start..start+32]);
    check_structural_rejection(&bad,&a);
}
#[test]
fn invalid_coinbase_marker_rejected() {
    let s=&fixture().small;
    let (b,a)=encoded(s);
    let tag=HEADER+s.ledger().known_count()*32+RECORD-9;
    let mut bad=b.clone();bad[tag]=2;
    check_structural_rejection(&bad,&a);
    let mut bad=b.clone();bad[tag+1..tag+9].copy_from_slice(&93u64.to_be_bytes());
    check_structural_rejection(&bad,&a);
    let mut bad=b.clone();bad[tag+1..tag+9].copy_from_slice(&97u64.to_be_bytes());
    check_structural_rejection(&bad,&a);
}
#[test]
fn invalid_range_proof_rejected_even_with_artificial_test_anchor() {
    let s=&fixture().small;
    let (mut b,a)=encoded(s);
    let start=HEADER+s.ledger().known_count()*32;
    #[cfg(not(feature = "preuves_agregees"))]
    b[start+96..start+96+LOWER_PROOF_LEN].fill(0);
    // Port AGREG01 2b : plus aucune preuve stockee ; l'engagement invalide reste refuse, et le cas
    // d'un engagement valide mais faux est traite par `agreg01_replay_is_the_authority`.
    #[cfg(feature = "preuves_agregees")]
    b[start+64..start+96].fill(0xff);
    check_structural_rejection(&b,&a);
}
// Ajout 2b (B-02) : checkpoint SANS UTXO venu d'un autre profil, meme ancre artificielle, refuse.
#[test]
fn foreign_profile_checkpoint_refused_even_when_empty() {
    for s in [&reference(), &fixture().small] {
        let (b,a)=encoded(s);
        for (i,(magic,domain)) in PROFILES.iter().enumerate() {
            if i==PROFILE { continue; }
            let mut foreign=b.clone(); foreign[..8].copy_from_slice(*magic);
            let mut h=Sha256::new(); h.update(domain); h.update(&foreign);
            let theirs=make_anchor(a.chain,a.height,a.tip,h.finalize().into());
            assert_eq!(restore(&foreign,&theirs,LIMITS),Err("checkpoint digest mismatch"));
            assert_eq!(restore(&foreign,&reanchor_for_structure_test(&foreign,&a),LIMITS),Err("checkpoint version"));
        }
    }
}
#[cfg(feature = "preuves_agregees")]
#[test]
fn agreg01_digest_without_operator_seal_refused() {
    let (b,a)=encoded(&fixture().small);
    // L'attaquant connait le format, recalcule le digest exact et signe avec SA cle.
    let seal=crate::crypto::sign_message(&generate_key(),SEAL_CONTEXT,
        &seal_message(&a.chain,a.height,&a.tip,&a.digest)).unwrap();
    for bad in [Anchor{seal,..a},Anchor{seal:[0;64],..a}] {
        assert_eq!(restore(&b,&bad,LIMITS),Err("checkpoint anchor not authenticated"));
    }
    assert!(restore(&b,&a,LIMITS).is_ok());
}
// Rejeu canonique integral depuis la base : seule autorite sur les montants. Compare TOUT l'etat.
#[cfg(feature = "preuves_agregees")]
fn restore_confirmed(bytes:&[u8],anchor:&Anchor,blocks:&[Block],now:u64)->Result<ConsensusState,&'static str>{
    let claimed=restore(bytes,anchor,LIMITS)?;
    let mut replayed=reference();
    for b in blocks { replayed.apply_block(b,now)?; }
    if replayed!=claimed { return Err("checkpoint differs from canonical replay"); }
    Ok(replayed)
}
#[cfg(feature = "preuves_agregees")]
#[test]
fn agreg01_replay_is_the_authority() {
    let f=fixture(); let s=&f.small; let now=f.final_state.timestamp();
    let (b,a)=encoded(s);
    assert_eq!(&restore_confirmed(&b,&a,&f.all[..3],now).unwrap(),s);
    let start=HEADER+s.ledger().known_count()*32;
    // Engagement valide mais gonfle a MAX_SUPPLY : aucune preuve locale ne peut le denoncer.
    let mut inflated=b.clone();
    inflated[start+64..start+96].copy_from_slice(
        &crate::crypto::commitment(crate::money::MAX_SUPPLY,&random_blinding()).unwrap());
    // 1. digest d'origine ; 2. sans sceau de l'operateur : refuses.
    assert_eq!(restore(&inflated,&a,LIMITS),Err("checkpoint digest mismatch"));
    assert_eq!(restore(&inflated,&Anchor{digest:digest(&inflated),..a},LIMITS),Err("checkpoint anchor not authenticated"));
    // 3. LIMITE EXPLICITE : un operateur qui scelle un etat faux serait cru par `restore`...
    let sealed=reanchor_for_structure_test(&inflated,&a);
    assert!(restore(&inflated,&sealed,LIMITS).is_ok());
    // ... mais le rejeu canonique le refuse toujours.
    assert_eq!(restore_confirmed(&inflated,&sealed,&f.all[..3],now),Err("checkpoint differs from canonical replay"));
}
#[test]
fn impossible_money_work_and_difficulty_rejected() {
    let (b,a)=encoded(&fixture().small);
    let mut bad=b.clone();bad[128..136].fill(0);
    check_structural_rejection(&bad,&a);
    let mut bad=b.clone();bad[88..128].fill(0);
    check_structural_rejection(&bad,&a);
    let mut bad=b.clone();bad[136..140].copy_from_slice(&0x2100ffffu32.to_be_bytes());
    check_structural_rejection(&bad,&a);
    let mut bad=b.clone();bad[148..156].fill(0);
    check_structural_rejection(&bad,&a);
    let mut bad=b.clone();bad[140..148].fill(0);
    check_structural_rejection(&bad,&a);
}
#[test]
fn missing_extra_wrong_chain_or_wrong_final_tip_rejected() {
    let f=fixture();
    let (b,a)=encoded(&f.mature);
    let now=f.final_state.timestamp();
    let e=expected(&f.final_state);
    assert!(recover(&b,&a,&f.tail[..f.tail.len()-1],e,now,LIMITS).is_err());
    let mut extra=f.tail.clone();extra.push(f.tail[0].clone());
    assert!(recover(&b,&a,&extra,e,now,LIMITS).is_err());
    assert!(recover(&b,&a,&f.tail,ExpectedTip{chain:[32;32],..e},now,LIMITS).is_err());
    assert!(recover(&b,&a,&f.tail,ExpectedTip{tip:[32;32],..e},now,LIMITS).is_err());
    assert!(recover(&b,&a,&f.tail,e,now,Limits{suffix:1,..LIMITS}).is_err());
}
#[test]
fn invalid_suffix_cannot_mutate_original_state() {
    let f=fixture();
    let (b,a)=encoded(&f.mature);
    let before=f.mature.clone();
    let mut tail=f.tail.clone();
    tail[0].previous=[0;32];
    assert!(recover(&b,&a,&tail,expected(&f.final_state),f.final_state.timestamp(),LIMITS).is_err());
    assert_eq!(f.mature,before);
    let mut tail=f.tail.clone();tail.swap(0,1);
    assert!(recover(&b,&a,&tail,expected(&f.final_state),f.final_state.timestamp(),LIMITS).is_err());
    assert_eq!(f.mature,before);
}
#[test]
fn future_checkpoint_rejected_during_recovery() {
    let s=reference();
    let (b,a)=encoded(&s);
    assert!(recover(&b,&a,&[],expected(&s),s.timestamp()-MAX_FUTURE_SECONDS-1,LIMITS).is_err());
    assert_eq!(recover(&b,&a,&[],expected(&s),s.timestamp(),LIMITS).unwrap(),s);
}


/// Claude : comble le trou révélé par la mutation R10. Une fenêtre de difficulté incohérente avec la
/// hauteur (window_blocks != âge % 10) ferait recalculer la difficulté au mauvais bloc après reprise.
#[test]
fn claude_window_blocks_inconsistent_with_height_rejected_even_reanchored() {
    let f = fixture();
    let s = &f.small;                                  // hauteur 96 : âge 3, fenêtre 3
    assert_eq!(s.difficulty.window_blocks(), 3);
    let (b, a) = encoded(s);
    let off = 8 + 32 + 8 + 32 + 8 + 40 + 8 + 4 + 8;    // champ window_blocks (u64 big-endian)
    assert_eq!(u64::from_be_bytes(b[off..off + 8].try_into().unwrap()), 3);
    for w in [1u64, 2, 4, 9] {
        let mut bad = b.clone();
        bad[off..off + 8].copy_from_slice(&w.to_be_bytes());
        assert!(restore(&bad, &reanchor_for_structure_test(&bad, &a), LIMITS).is_err(), "fenêtre {w} acceptée");
    }
}
