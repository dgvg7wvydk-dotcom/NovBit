//! Test-only cross-language verifier. No live witness client or consensus integration.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest,Sha256};
const VECTOR:&[u8]=include_bytes!("data/anchor_lab01_vector.bin");
const WRITER:&[u8]=b"NOVBIT-ANCHOR-WRITER-V1\0";
const WITNESS:&[u8]=b"NOVBIT-ANCHOR-WITNESS-V1\0";
const HEAD:&[u8]=b"NOVBIT-ANCHOR-HEAD-V1\0";
const RECORD:&[u8]=b"NOVBIT-ANCHOR-RECORD-V1\0";
const PAYLOAD:&[u8]=b"NOVBIT-ANCHOR-PAYLOAD-V1\0";
const MAX_SEQ:u64=4096;
const MAX_PAYLOAD:usize=16*1024*1024;

fn hash(domain:&[u8],bytes:&[u8])->[u8;32]{
    let mut h=Sha256::new();h.update(domain);h.update(bytes);h.finalize().into()
}
fn num(b:&[u8])->u64{u64::from_be_bytes(b.try_into().unwrap())}
fn zero(b:&[u8])->bool{b.iter().all(|v|*v==0)}
fn strict(key:&[u8],domain:&[u8],msg:&[u8],sig:&[u8])->Result<(),&'static str>{
    let key:[u8;32]=key.try_into().map_err(|_|"key size")?;
    let key=VerifyingKey::from_bytes(&key).map_err(|_|"key encoding")?;
    if key.is_weak(){return Err("weak key");}
    let sig=Signature::from_bytes(&sig.try_into().map_err(|_|"signature length")?);
    let mut data=domain.to_vec();data.extend_from_slice(msg);
    key.verify_strict(&data,&sig).map_err(|_|"signature")
}
struct Input<'a>{
    writer:&'a [u8], witnesses:[&'a [u8];2],
    proposal:&'a [u8], writer_sig:&'a [u8], receipts:[&'a [u8];2],
    heads:[&'a [u8];2], head_sigs:[&'a [u8];2], challenge:&'a [u8],
    payload:&'a [u8], expected_context:&'a [u8],
}
// The caller must retain pins and expected_context independently, supply a
// new unpredictable challenge, query both live witnesses, and quiesce writes.
// This function checks cryptographic evidence, NOT consensus validity or
// freshness if its caller supplies an old challenge. No production entry point.
fn verify(x:&Input<'_>)->Result<[u8;32],&'static str>{
    let p=x.proposal;
    if p.len()!=185 || &p[..8]!=b"NVBANC01"{return Err("proposal format");}
    let context=&p[8..73];
    if context!=x.expected_context || zero(&context[..32]) || zero(&context[32..64])
        || !(1..=4).contains(&context[64]){return Err("context");}
    let seq=num(&p[73..81]);
    if seq==0 || seq>MAX_SEQ || (seq==1)!=zero(&p[81..113])
        || zero(&p[113..145]) || zero(&p[153..185]) {return Err("proposal invariant");}
    if x.payload.len()>MAX_PAYLOAD || p[113..145]!=hash(PAYLOAD,x.payload){return Err("payload");}
    if x.challenge.len()!=32 || zero(x.challenge){return Err("challenge");}
    if x.witnesses[0]==x.witnesses[1] || x.witnesses.contains(&x.writer){return Err("distinct pins");}
    strict(x.writer,WRITER,p,x.writer_sig)?;
    let digest=hash(RECORD,p);
    let mut expected=b"NVBHED01".to_vec();
    expected.extend_from_slice(context);expected.extend_from_slice(&seq.to_be_bytes());
    expected.extend_from_slice(&digest);expected.extend_from_slice(x.challenge);
    for i in 0..2 {
        strict(x.witnesses[i],WITNESS,p,x.receipts[i])?;
        if x.heads[i]!=expected.as_slice(){return Err("head identity/freshness");}
        strict(x.witnesses[i],HEAD,x.heads[i],x.head_sigs[i])?;
    }
    Ok(digest)
}
fn input<'a>()->Input<'a>{
    assert_eq!(VECTOR.len(),813);
    Input{writer:&VECTOR[..32],witnesses:[&VECTOR[32..64],&VECTOR[64..96]],
        proposal:&VECTOR[96..281],writer_sig:&VECTOR[281..345],receipts:[&VECTOR[345..409],&VECTOR[409..473]],
        heads:[&VECTOR[473..618],&VECTOR[473..618]],head_sigs:[&VECTOR[618..682],&VECTOR[682..746]],
        challenge:&VECTOR[746..778],payload:&VECTOR[778..],expected_context:&VECTOR[104..169]}
}
#[test]
fn python_vector_signatures_and_domains_verified(){
    let x=input();assert_eq!(verify(&x).unwrap(),hash(RECORD,x.proposal));
}
#[test]
fn forged_payload_and_foreign_context_refused(){
    let mut x=input();x.payload=b"other";assert!(verify(&x).is_err());
    let mut x=input();let mut c=x.expected_context.to_vec();c[0]^=1;
    x.expected_context=&c;assert!(verify(&x).is_err());
}
#[test]
fn missing_or_duplicate_witness_or_writer_overlap_refused(){
    let mut x=input();x.receipts[1]=&[];assert!(verify(&x).is_err());
    let mut x=input();x.witnesses[1]=x.witnesses[0];assert!(verify(&x).is_err());
    let mut x=input();x.witnesses[1]=x.writer;assert!(verify(&x).is_err());
    let mut x=input();x.receipts.swap(0,1);assert!(verify(&x).is_err());
}
#[test]
fn previous_live_attestation_refused_with_new_challenge(){
    let mut x=input();x.challenge=&[7;32];assert!(verify(&x).is_err());
    let mut x=input();x.challenge=&[0;32];assert!(verify(&x).is_err());
}
#[test]
fn signature_corruption_and_head_divergence_refused(){
    let mut x=input();let mut sig=x.writer_sig.to_vec();sig[0]^=1;x.writer_sig=&sig;assert!(verify(&x).is_err());
    let mut x=input();let mut sig=x.receipts[1].to_vec();sig[63]^=1;x.receipts[1]=&sig;assert!(verify(&x).is_err());
    let mut x=input();let mut sig=x.head_sigs[1].to_vec();sig[30]^=1;x.head_sigs[1]=&sig;assert!(verify(&x).is_err());
    let mut x=input();let mut head=x.heads[1].to_vec();head[81]^=1;x.heads[1]=&head;assert!(verify(&x).is_err());
}
#[test]
fn malformed_proposal_or_changed_sequence_refused(){
    let mut x=input();x.proposal=&x.proposal[..184];assert!(verify(&x).is_err());
    let mut x=input();let mut p=x.proposal.to_vec();p[73..81].copy_from_slice(&2u64.to_be_bytes());x.proposal=&p;
    assert!(verify(&x).is_err());
    let mut x=input();let mut p=x.proposal.to_vec();p[145..153].copy_from_slice(&94u64.to_be_bytes());x.proposal=&p;
    assert!(verify(&x).is_err());
}
#[test]
fn weak_identity_public_key_refused(){
    let mut x=input();let mut key=[0u8;32];key[0]=1;x.witnesses[0]=&key;
    assert!(verify(&x).is_err());
}
