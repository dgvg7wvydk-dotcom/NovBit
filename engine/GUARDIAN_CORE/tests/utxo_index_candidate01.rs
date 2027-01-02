//! Independent integration tests: real public consensus API, no copied ledger.
use std::sync::OnceLock;
use novbit_bulletproofs::{
    block::{Block, Coinbase}, consensus::{valid_work, ConsensusState},
    crypto::{create_output, generate_key, public_key, random_blinding},
    money::{reward, UNIT}, transaction::SignedTransaction,
    transaction_intent::{Id, TransactionIntent, NETWORK, VERSION},
};
use novbit_core_bridge::utxo_index_candidate::{
    IndexAnchor, IndexError, IndexLimits, Maturity, UtxoIndex,
};
use sha2::{Digest, Sha256};

const CHAIN: Id = [31;32];
const LIMITS: IndexLimits = IndexLimits { known: 1000, unspent: 1000, bytes: 1_000_000 };
const HEADER: usize = 156;
const RECORD: usize = if cfg!(feature = "preuves_agregees") { 105 } else { 137 };
// Valeurs attendues ecrites en dur : (magic, domaine) des trois profils.
const PROFILES: [(&[u8; 8], &[u8]); 3] = [
    (b"NOVBUTX1", b"NOVBIT-LOCAL-UTXO-INDEX-V1\0"),
    (b"NOVBUTD1", b"NOVBIT-LOCAL-UTXO-INDEX-DOMAINE01-V1\0"),
    (b"NOVBUTA1", b"NOVBIT-LOCAL-UTXO-INDEX-AGREG01-V1\0"),
];
const PROFILE: usize = if cfg!(feature = "preuves_agregees") { 2 } else if cfg!(feature = "testnet_prive") { 1 } else { 0 };
fn reference() -> ConsensusState { ConsensusState::experimental_reference([93;32], 100_000).unwrap() }
fn mine(mut block: Block) -> Block {
    block.seal().unwrap();
    for nonce in 0..1_000_000 {
        block.nonce = nonce;
        block.hash = block.calculate_hash().unwrap();
        if valid_work(&block.hash, block.bits) { return block; }
    }
    panic!("bounded test mining exhausted");
}
fn mining_template(state: &ConsensusState) -> Block {
    let mut b = Block::new(state.height()+1, state.tip(), state.timestamp()+600, state.next_bits());
    let owner = generate_key();
    let blind = random_blinding();
    b.coinbase = Some(Coinbase {
        id:[0;32], output:create_output(public_key(&owner), reward(b.height), &blind).unwrap(),
        range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(b.height), &blind)]).unwrap(),
        blinding:blind.to_bytes(),
    });
    b
}
fn append(state: &mut ConsensusState, b: Block) -> Block {
    let b = mine(b);
    state.apply_block(&b, b.timestamp).unwrap();
    b
}
struct Fixture {
    immature: ConsensusState, mature: ConsensusState, spent: ConsensusState,
    first_id: Id, first_owner: Id, receiver: Id, new_id: Id,
}
fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut state = reference();
        let key = generate_key();
        let owner = public_key(&key);
        let blind = random_blinding();
        let mut b = mining_template(&state);
        b.coinbase = Some(Coinbase {
            id: [0;32], output: create_output(owner, 50*UNIT, &blind).unwrap(),
            range_proof: novbit_bulletproofs::crypto::prove_range(&[(50*UNIT, &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });
        let first = append(&mut state, b).coinbase.unwrap().id;
        while state.height() < 192 { let b = mining_template(&state); append(&mut state, b); }
        let immature = state.clone();  // next height 193, age 99
        let b = mining_template(&state); append(&mut state, b);
        let mature = state.clone();    // next height 194, age 100
        let receiver_key = generate_key();
        let receiver = public_key(&receiver_key);
        let intent = TransactionIntent {
            network: NETWORK.to_vec(), version: VERSION, inputs: vec![first],
            outputs: vec![create_output(receiver, 50*UNIT, &blind).unwrap()], range_proof: novbit_bulletproofs::crypto::prove_range(&[(50*UNIT, &blind)]).unwrap(), fee: 0,
        };
        let mut tx = SignedTransaction::new(intent).unwrap();
        tx.sign(&[&key]).unwrap();
        let new_id = tx.output_ids[0];
        let mut b = mining_template(&state);
        b.transactions.push(tx);
        append(&mut state, b);
        Fixture { immature, mature, spent:state, first_id:first, first_owner:owner, receiver, new_id }
    })
}
fn index(state: &ConsensusState) -> UtxoIndex { UtxoIndex::from_state(state, CHAIN, LIMITS).unwrap() }
fn encoded(state: &ConsensusState) -> (Vec<u8>, IndexAnchor) {
    let i = index(state);
    (i.encode(LIMITS).unwrap(), i.anchor(LIMITS).unwrap())
}
fn resign_for_structure_test(bytes: &[u8], original: &IndexAnchor) -> IndexAnchor {
    // Only tests: pretend the mutated file's digest is independently authorized,
    // so the structural parser is reached instead of stopping at identity.
    let mut h = Sha256::new();
    h.update(PROFILES[PROFILE].1);
    h.update(bytes);
    IndexAnchor { context: original.context, digest: h.finalize().into() }
}

#[test]
fn empty_state_has_no_historical_balances() {
    let i = index(&reference());
    assert_eq!(i.known_count(), 0);
    assert_eq!(i.unspent_count(), 0);
    assert_eq!(i.context().issued, reference().issued());
    let (b,a) = encoded(&reference());
    assert_eq!(b.len(), HEADER);
    assert_eq!(UtxoIndex::decode_anchored(&b,&a,LIMITS).unwrap(), i);
}
#[test]
fn canonical_consensus_outputs_exact_and_sorted_owner_index() {
    let f = fixture();
    let i = index(&f.mature);
    assert_eq!(i.known_count(), f.mature.ledger().known_count());
    assert_eq!(i.unspent_count(), f.mature.ledger().unspent_count());
    for x in f.mature.ledger().unspent_outputs() {
        let indexed = i.get(&x.id).unwrap();
        assert_eq!(indexed.owner,x.output.owner);
        assert_eq!(indexed.commitment,x.output.commitment);
        assert_eq!(indexed.coinbase_height,f.mature.coinbase_created_height(&x.id));
        assert!(i.ids_for_owner(&indexed.owner).contains(&x.id));
        #[cfg(not(feature = "preuves_agregees"))]
        {
        let mut h = Sha256::new();
        h.update(b"NOVBIT-UTXO-PROOFS-V1\0");
        h.update(&x.output.lower_proof); h.update(&x.output.upper_proof);
        let digest: Id = h.finalize().into();
        assert_eq!(indexed.proofs_digest, digest);
        }
        assert!(i.ids_for_owner(&indexed.owner).windows(2).all(|p| p[0] < p[1]));
    }
}
#[test]
fn maturity_exact_boundary_and_spent_ids_retained() {
    let f=fixture();
    assert_eq!(index(&f.immature).maturity_for_next_block(&f.first_id), Some(Maturity::Immature));
    assert_eq!(index(&f.mature).maturity_for_next_block(&f.first_id), Some(Maturity::Mature));
    let i=index(&f.spent);
    assert!(i.was_created(&f.first_id));
    assert!(i.get(&f.first_id).is_none());
    assert!(i.ids_for_owner(&f.first_owner).is_empty());
    assert_eq!(i.ids_for_owner(&f.receiver), &[f.new_id]);
    assert_eq!(i.maturity_for_next_block(&f.new_id), Some(Maturity::NotCoinbase));
    assert_eq!(i.known_count(), i.unspent_count()+1);
}
#[test]
fn roundtrip_and_deterministic_serialization() {
    let f=fixture();
    let (b,a)=encoded(&f.spent);
    assert_eq!(encoded(&f.spent), (b.clone(),a));
    assert_eq!(UtxoIndex::decode_anchored(&b,&a,LIMITS).unwrap(),index(&f.spent));
    assert_eq!(UtxoIndex::read_anchored(b.as_slice(),&a,LIMITS).unwrap(),index(&f.spent));
}
#[test]
fn stale_and_cross_network_cache_refused() {
    let f=fixture();
    let (old,old_anchor)=encoded(&f.mature);
    let (_,current)=encoded(&f.spent);
    assert_eq!(UtxoIndex::decode_anchored(&old,&current,LIMITS),Err(IndexError::Identity));
    let mut wrong=old_anchor; wrong.context.chain_id=[32;32];
    assert_eq!(UtxoIndex::decode_anchored(&old,&wrong,LIMITS),Err(IndexError::Identity));
}
#[test]
fn corrupted_bytes_and_extra_bytes_refused() {
    let (b,a)=encoded(&fixture().spent);
    for pos in [0,8,40,80,140,155,156,b.len()-1] {
        let mut bad=b.clone();bad[pos]^=1;
        assert!(UtxoIndex::decode_anchored(&bad,&a,LIMITS).is_err());
    }
    let mut bad=b.clone();bad.push(0);
    assert!(UtxoIndex::decode_anchored(&bad,&a,LIMITS).is_err());
    assert!(UtxoIndex::decode_anchored(&b[..b.len()-1],&a,LIMITS).is_err());
}
#[test]
fn byte_and_count_budgets_refused() {
    let f=fixture(); let (b,a)=encoded(&f.spent);
    let small=IndexLimits { bytes:b.len() as u64-1,..LIMITS };
    assert_eq!(UtxoIndex::read_anchored(b.as_slice(),&a,small),Err(IndexError::Limit));
    assert_eq!(index(&f.spent).encode(small),Err(IndexError::Limit));
    assert_eq!(UtxoIndex::from_state(&f.spent,CHAIN,IndexLimits{known:1,..LIMITS}),Err(IndexError::Limit));
    assert_eq!(UtxoIndex::decode_anchored(&b,&a,IndexLimits{unspent:1,..LIMITS}),Err(IndexError::Limit));
}
#[test]
fn huge_forged_counts_refused_before_allocation() {
    let (mut b,a)=encoded(&reference());
    b[140..148].copy_from_slice(&u64::MAX.to_le_bytes());
    let a=resign_for_structure_test(&b,&a);
    assert_eq!(UtxoIndex::decode_anchored(&b,&a,LIMITS),Err(IndexError::Limit));
}
#[test]
fn duplicate_known_id_with_recomputed_digest_refused() {
    let (mut b,a)=encoded(&fixture().spent);
    let first=b[HEADER..HEADER+32].to_vec();
    b[HEADER+32..HEADER+64].copy_from_slice(&first);
    let a=resign_for_structure_test(&b,&a);
    assert_eq!(UtxoIndex::decode_anchored(&b,&a,LIMITS),Err(IndexError::Format));
}
#[test]
fn invalid_coinbase_flag_and_unknown_output_refused_even_with_test_anchor() {
    let f=fixture();let (b,a)=encoded(&f.spent);
    let start=HEADER+f.spent.ledger().known_count()*32;
    assert_eq!(b.len(),start+f.spent.ledger().unspent_count()*RECORD);
    let mut wrong=b.clone();
    wrong[start+RECORD-9]=2;
    let fake=resign_for_structure_test(&wrong,&a);
    assert_eq!(UtxoIndex::decode_anchored(&wrong,&fake,LIMITS),Err(IndexError::Format));
    let mut wrong=b.clone();
    // zero is ordered before the remaining IDs but cannot be an output.
    wrong[start..start+32].fill(0);
    let fake=resign_for_structure_test(&wrong,&a);
    assert_eq!(UtxoIndex::decode_anchored(&wrong,&fake,LIMITS),Err(IndexError::Invariant));
}
#[test]
fn context_mismatch_and_zero_chain_id_refused() {
    let (b,a)=encoded(&reference());
    let mut fake=a;fake.context.issued+=1;
    assert_eq!(UtxoIndex::decode_anchored(&b,&fake,LIMITS),Err(IndexError::Identity));
    assert_eq!(UtxoIndex::from_state(&reference(),[0;32],LIMITS),Err(IndexError::Invariant));
}
#[test]
fn rebuilding_at_earlier_state_does_not_mutate_consensus() {
    let f=fixture();
    let before=f.mature.clone();
    let other=index(&f.spent);
    let prior=index(&f.mature);
    assert_ne!(other.context().tip,prior.context().tip);
    assert!(prior.get(&f.first_id).is_some());
    assert_eq!(f.mature,before);
}
/// Ajout 2b (B-02) : cache d'un autre profil refuse dans les deux sens, y compris vide.
#[test]
fn foreign_profile_cache_refused_even_when_empty() {
    for s in [&reference(), &fixture().spent] {
        let (b,a)=encoded(s);
        assert_eq!(&b[..8],PROFILES[PROFILE].0);
        for (i,(magic,domain)) in PROFILES.iter().enumerate() {
            if i==PROFILE { continue; }
            let mut foreign=b.clone(); foreign[..8].copy_from_slice(*magic);
            let mut h=Sha256::new(); h.update(domain); h.update(&foreign);
            let theirs=IndexAnchor{context:a.context,digest:h.finalize().into()};
            assert_eq!(UtxoIndex::decode_anchored(&foreign,&theirs,LIMITS),Err(IndexError::Identity));
            let relabeled=resign_for_structure_test(&foreign,&a);
            assert_eq!(UtxoIndex::decode_anchored(&foreign,&relabeled,LIMITS),Err(IndexError::Format));
        }
    }
}
/// Ajout 2b : cache dont un engagement est altere -> refuse par l'ancre ; reconstruction depuis l'etat rejoue.
#[test]
fn altered_commitment_refused_then_rebuilt_from_state() {
    let f=fixture(); let (b,a)=encoded(&f.spent);
    let start=HEADER+f.spent.ledger().known_count()*32;
    let mut bad=b.clone(); bad[start+64]^=1;
    assert_eq!(UtxoIndex::decode_anchored(&bad,&a,LIMITS),Err(IndexError::Identity));
    let fake=resign_for_structure_test(&bad,&a);
    assert_ne!(fake,a);
    // Meme si l'on suppose un digest accepte a tort, le cache differe de l'index reconstruit.
    assert_ne!(UtxoIndex::decode_anchored(&bad,&fake,LIMITS).unwrap(),index(&f.spent));
    assert_eq!(index(&f.spent).encode(LIMITS).unwrap(),b);
}
