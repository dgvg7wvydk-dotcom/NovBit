//! Independent audit fixture for exact AGREG01 step 1. No production modification.
//! Copy into GUARDIAN_CORE/core/tests/; run with --features preuves_agregees.
#![cfg(feature = "preuves_agregees")]
#![cfg(not(feature = "hybride01"))] // ecrit pour les montants caches ; le profil HYBRIDE01 a ses propres tests
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
use merlin::Transcript;
use novbit_bulletproofs::{agreg01 as ag, money::MAX_SUPPLY as MAX,
    testnet_profile_domaine01 as profile, transaction_intent::NETWORK};

// Independently pin the *protocol*, not the candidate's transcript implementation.
fn transcript(ctx: &[u8], real: &[[u8;32]]) -> Transcript {
    let mut t = Transcript::new(b"NOVBIT-AGG-RANGE-V1");
    t.append_message(b"context", ctx);
    t.append_u64(b"outputs", real.len() as u64);
    for c in real { t.append_message(b"C", c); }
    t
}
fn commit(v: u64, r: Scalar) -> [u8;32] {
    PedersenGens::default().commit(Scalar::from(v), r).compress().to_bytes()
}
fn raw_proof(real: &[[u8;32]], values: &[u64], masks: &[Scalar], ctx: &[u8]) -> (Vec<u8>, Vec<CompressedRistretto>) {
    let bp = BulletproofGens::new(64, values.len());
    let pc = PedersenGens::default();
    let (p, full) = RangeProof::prove_multiple(&bp, &pc, &mut transcript(ctx,real), values,masks,64).unwrap();
    // Prove it is valid for the attacker's actual vector before asserting rejection.
    p.verify_multiple(&bp, &pc, &mut transcript(ctx,real), &full,64).unwrap();
    (p.to_bytes(), full)
}
fn r(v: u64) -> Scalar { Scalar::from(v) }
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

#[test]
fn a01_pin_transcript_and_independent_ristretto_vectors() {
    let a = [0,MAX,1234]; let b = [r(7),r(8),r(9)];
    let c = [commit(a[0],b[0]), commit(a[1],b[1]), commit(a[2],b[2])];
    assert_eq!(hex(&c[0]),"ae8f4180fd4eed5b16bcec7f462ca9d6707a79069191767bfc5196b3c519c476");
    assert_eq!(hex(&c[1]),"84c40ea55745a45d71f91869fbd22e9e5c155ae0d78d70cc3fe96d58632fdd2f");
    assert_eq!(hex(&c[2]),"04d88014643cc77a7940baff474377400d6991ae0e61a574cb1c1dc323d78060");
    let (p, full)=raw_proof(&c, &[0,MAX,MAX,0,1234,MAX-1234,0,0],
        &[b[0],-b[0],b[1],-b[1],b[2],-b[2],Scalar::ZERO,Scalar::ZERO],NETWORK);
    assert_eq!(hex(full[1].as_bytes()),"10d0e04e885f31e41479d52ce9f64885a353cfdd0b99d7372ab80f0fc3ea1074");
    assert_eq!(hex(full[3].as_bytes()),"0824d477e90499864f4d1fd48d0fb798b92e57840152fd0c1f1241945b475863");
    assert_eq!(hex(full[5].as_bytes()),"d4641242ea4aac39551f9dd0c3fdca8da4aaf450836b4fbbf7804e4c67f8547b");
    assert_eq!(full[6].to_bytes(),[0;32]); assert_eq!(full[7].to_bytes(),[0;32]);
    assert_eq!(p.len(),864); ag::verify(&c,&p,NETWORK).unwrap();
}
#[test]
fn a02_raw_over_cap_and_false_complement() {
    let c=[commit(MAX+1,r(7))];
    let (p,_)=raw_proof(&c,&[MAX+1,0],&[r(7),-r(7)],NETWORK);
    assert_eq!(ag::verify(&c,&p,NETWORK),Err("aggregated proof rejected"));
}
#[test]
fn a03_raw_wrapping_complement() {
    let c=[commit(MAX+1,r(7))];
    let (p,_)=raw_proof(&c,&[MAX+1,u64::MAX],&[r(7),-r(7)],NETWORK);
    assert_eq!(ag::verify(&c,&p,NETWORK),Err("aggregated proof rejected"));
}
#[test]
fn a04_wrong_complement_mask() {
    let c=[commit(10,r(7))];
    let (p,_)=raw_proof(&c,&[10,MAX-10],&[r(7),r(8)],NETWORK);
    assert_eq!(ag::verify(&c,&p,NETWORK),Err("aggregated proof rejected"));
}
#[test]
fn a05_wrong_padding_even_for_zero_value() {
    let c=[commit(1,r(7)),commit(2,r(8)),commit(3,r(9))];
    let masks=[r(7),-r(7),r(8),-r(8),r(9),-r(9),Scalar::ZERO,Scalar::ZERO];
    let vals=[1,MAX-1,2,MAX-2,3,MAX-3,1,0];
    let (p,_)=raw_proof(&c,&vals,&masks,NETWORK);
    assert_eq!(ag::verify(&c,&p,NETWORK),Err("aggregated proof rejected"));
    let mut masks2=masks; masks2[6]=r(10);
    let (p,_)=raw_proof(&c,&[1,MAX-1,2,MAX-2,3,MAX-3,0,0],&masks2,NETWORK);
    assert_eq!(ag::verify(&c,&p,NETWORK),Err("aggregated proof rejected"));
}
#[test]
fn a06_real_neutral_commitment_forbidden_even_with_valid_raw_proof() {
    let c=[[0;32]];
    let (p,_)=raw_proof(&c,&[0,MAX],&[Scalar::ZERO,Scalar::ZERO],NETWORK);
    assert_eq!(ag::verify(&c,&p,NETWORK), Err("neutral commitment forbidden"));
}
#[test]
fn a07_no_nonzero_blind_policy_in_consensus_documented() {
    // This is a characterization, not an endorsement of using public amount openings.
    for v in [1,MAX] {
        let c=[commit(v,Scalar::ZERO)];
        assert!(ag::prove(&[v],&[Scalar::ZERO],NETWORK).is_err());
        let (p,_)=raw_proof(&c,&[v,MAX-v],&[Scalar::ZERO,Scalar::ZERO],NETWORK);
        ag::verify(&c,&p,NETWORK).unwrap();
    }
}
#[test]
fn a08_profiles_a_b_and_default() {
    // PORT 2b (Claude, a relire par l'auditeur) : seule modification de ce fichier. Le reseau AGREG01
    // est desormais le profil 3 (B-01) ; le profil A devient un reseau ETRANGER et doit etre refuse.
    assert_eq!(NETWORK,profile::wire_network(profile::INSTANCE_AGREG01).as_slice());
    let pa=profile::wire_network(profile::INSTANCE_A);
    let (p,c)=ag::prove(&[9],&[r(7)],NETWORK).unwrap(); assert!(ag::verify(&c,&p,&pa).is_err());
    let (p,c)=ag::prove(&[9],&[r(7)],&pa).unwrap(); assert!(ag::verify(&c,&p,NETWORK).is_err());
    let b=profile::wire_network(2);
    let (p,c)=ag::prove(&[9],&[r(7)],NETWORK).unwrap();
    ag::verify(&c,&p,NETWORK).unwrap();
    assert!(ag::verify(&c,&p,&b).is_err());
    assert!(ag::verify(&c,&p,b"NOVBIT-V3.1-EXPERIMENTAL").is_err());
    let (q,d)=ag::prove(&[9],&[r(7)],&b).unwrap();
    assert_eq!(c,d); ag::verify(&d,&q,&b).unwrap();
    assert!(ag::verify(&d,&q,NETWORK).is_err());
}
#[test]
fn a09_exact_all_sizes_and_max_capacity() {
    for k in 1usize..=64 {
        let m=(2*k).next_power_of_two();
        assert_eq!(ag::party_count(k),Ok(m));
        assert_eq!(ag::proof_size(k),Ok(32*(2*(64*m).ilog2() as usize+9)));
    }
    for k in [0,65,usize::MAX] { assert!(ag::party_count(k).is_err()); }
    for k in [33usize,64] { // largest bucket, padded and unpadded
        let a:Vec<_>=(1..=k as u64).collect();
        let b:Vec<_>=(1..=k as u64).map(r).collect();
        let (p,c)=ag::prove(&a,&b,NETWORK).unwrap();
        assert_eq!(p.len(),1120); ag::verify(&c,&p,NETWORK).unwrap();
        let mut bad=p; bad[96]^=1; assert!(ag::verify(&c,&bad,NETWORK).is_err());
    }
}
#[test]
fn a10_bad_scalar_encoding_and_bad_points() {
    let (p,c)=ag::prove(&[9],&[r(7)],NETWORK).unwrap();
    for start in [128usize,160,192,p.len()-64,p.len()-32] {
        let mut bad=p.clone(); bad[start..start+32].fill(0xff);
        assert_eq!(ag::verify(&c,&bad,NETWORK),Err("invalid aggregated proof encoding"));
    }
    for start in [0usize,32,64,96,224] {
        let mut bad=p.clone(); bad[start..start+32].fill(0xff);
        assert!(ag::verify(&c,&bad,NETWORK).is_err());
    }
    assert_eq!(ag::verify(&[[0xff;32]],&p,NETWORK),Err("invalid commitment"));
}
#[test]
fn a11_same_bucket_and_identical_prefix() {
    let (p,c)=ag::prove(&[1,2,3],&[r(7),r(8),r(9)],NETWORK).unwrap();
    let (_,d)=ag::prove(&[1,2,3,4],&[r(7),r(8),r(9),r(10)],NETWORK).unwrap();
    assert_eq!(&d[..3],c.as_slice()); assert_eq!(ag::proof_size(3),ag::proof_size(4));
    assert!(ag::verify(&d,&p,NETWORK).is_err());
}
#[test]
fn a12_legacy_two_individual_proofs_not_aggregate() {
    let pc=PedersenGens::default(); let bp=BulletproofGens::new(64,1);
    let (lo,c)=RangeProof::prove_single(&bp,&pc,&mut Transcript::new(b"NOVBIT-LOWER-V1"),7,&r(9),64).unwrap();
    let (hi,_)=RangeProof::prove_single(&bp,&pc,&mut Transcript::new(b"NOVBIT-UPPER-V1"),MAX-7,&(-r(9)),64).unwrap();
    let mut p=lo.to_bytes(); p.extend_from_slice(&hi.to_bytes());
    assert_eq!(p.len(),1344); assert_eq!(ag::verify(&[c.to_bytes()],&p,NETWORK),Err("invalid aggregated proof length"));
}
