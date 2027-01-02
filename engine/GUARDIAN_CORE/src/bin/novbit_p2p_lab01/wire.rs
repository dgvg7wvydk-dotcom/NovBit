//! Authenticated bounded pull-only protocol, restricted to laboratory peers.
//! Authentication and message integrity only: no traffic confidentiality.
use std::{
    io::{self,Read,Write},net::{Ipv4Addr,SocketAddr,SocketAddrV4,TcpStream,Shutdown},
    time::{Duration,Instant},
};
use ed25519_dalek::{Signature,Signer,SigningKey,VerifyingKey};
use novbit_bulletproofs::crypto::generate_key;
use sha2::{Digest,Sha256};

pub type R<T>=Result<T,String>;
pub const MAX_BODY:usize=4*1024*1024;
const MAGIC:&[u8;8]=b"NVBPEER1";
const SERVER:&[u8]=b"NOVBIT-P2P-LAB-SERVER-V1\0";
const CLIENT:&[u8]=b"NOVBIT-P2P-LAB-REQUEST-V1\0";
const RESPONSE:&[u8]=b"NOVBIT-P2P-LAB-RESPONSE-V1\0";
const GET:u8=1;
const TIME:Duration=Duration::from_secs(30);
/// CLAUDE P2P-2: a silent or slow pre-authentication peer may hold the sequential
/// server only this long (hello must arrive), not the full 30 s exchange deadline.
const PREAUTH:Duration=Duration::from_secs(5);

#[derive(Clone,Debug)]
pub struct Peer {pub address:SocketAddrV4,pub key:[u8;32]}
pub fn err<E:std::fmt::Debug>(e:E)->String{format!("{e:?}")}
#[cfg(not(feature="testnet_prive"))]
pub fn chain_id()->[u8;32]{Sha256::digest(b"NOVBIT-P2P-PRIVATE-LAB01-NON-MAINNET").into()}
/// LAB02 (Claude): distinct framing identity; a LAB01 node and a testnet node refuse each other.
#[cfg(feature="testnet_prive")]
pub fn chain_id()->[u8;32]{novbit_bulletproofs::testnet_profile_domaine01::chain_id(novbit_bulletproofs::testnet_profile_domaine01::INSTANCE_ACTIVE)}
pub fn allowed_ip(ip:Ipv4Addr)->bool{ip.is_loopback()||ip.is_private()}
/// CLAUDE P2P-1: a TCP source outside the pinned peer IPs cannot be a peer.
pub fn listed_source(remote:&SocketAddr,allow:&[Peer])->bool{
    matches!(remote,SocketAddr::V4(a) if allowed_ip(*a.ip())&&allow.iter().any(|p|p.address.ip()==a.ip()))
}
pub fn address(s:&str,bind:bool)->R<SocketAddrV4>{
    let a:SocketAddrV4=s.parse().map_err(err)?;
    if !allowed_ip(*a.ip())||(!bind&&a.port()==0){return Err("only explicit IPv4 loopback/RFC1918 addresses permitted".into());}
    Ok(a)
}
pub fn hex(b:&[u8])->String{b.iter().map(|n|format!("{n:02x}")).collect()}
pub fn unhex32(s:&str)->R<[u8;32]>{
    if s.len()!=64||!s.bytes().all(|c|c.is_ascii_hexdigit()){return Err("expected 64 hex digits".into());}
    let mut b=[0;32];for (i,x) in b.iter_mut().enumerate(){*x=u8::from_str_radix(&s[i*2..i*2+2],16).map_err(err)?;}Ok(b)
}
pub fn valida_key(key:&[u8;32])->R<VerifyingKey>{
    let k=VerifyingKey::from_bytes(key).map_err(err)?;
    if k.is_weak(){return Err("weak public key".into());}Ok(k)
}
pub fn peers(text:&str,own:[u8;32])->R<Vec<Peer>>{
    if text.len()>8192{return Err("peer configuration limit".into());}
    let mut v:Vec<Peer>=Vec::new();
    for line in text.lines(){
        let line=line.trim();if line.is_empty()||line.starts_with('#'){continue;}
        let fields:Vec<_>=line.split_whitespace().collect();
        if fields.len()!=2||v.len()>=32{return Err("peer line/limit".into());}
        let a=address(fields[0],false)?;let key=unhex32(fields[1])?;
        valida_key(&key)?;
        if key==own||v.iter().any(|p|p.key==key||p.address==a){return Err("self/duplicate peer".into());}
        v.push(Peer{address:a,key});
    }
    Ok(v)
}
pub fn left(end:Instant)->R<Duration>{
    let d=end.checked_duration_since(Instant::now()).ok_or("deadline")?;
    if d.is_zero(){Err("deadline".into())}else{Ok(d)}
}
pub fn read(s:&mut TcpStream,mut dst:&mut[u8],end:Instant)->R<()>{
    while !dst.is_empty(){
        s.set_read_timeout(Some(left(end)?)).map_err(err)?;
        match s.read(dst){
            Ok(0)=>return Err("truncated".into()),
            Ok(n)=>{let(_,rest)=dst.split_at_mut(n);dst=rest;},
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(err(e)),
        }
    }Ok(())
}
pub fn write(s:&mut TcpStream,mut b:&[u8],end:Instant)->R<()>{
    while !b.is_empty(){
        s.set_write_timeout(Some(left(end)?)).map_err(err)?;
        match s.write(b){
            Ok(0)=>return Err("short write".into()),
            Ok(n)=>b=&b[n..],
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(err(e)),
        }
    }Ok(())
}
pub fn eof(s:&mut TcpStream,end:Instant)->R<()>{
    let mut b=[0;1];loop{
        s.set_read_timeout(Some(left(end)?)).map_err(err)?;
        match s.read(&mut b){
            Ok(0)=>return Ok(()),Ok(_)=>return Err("trailing bytes".into()),
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,Err(e)=>return Err(err(e)),
        }
    }
}
fn msg(domain:&[u8],hello:&[u8;136],nonce:&[u8;32],extra:&[u8])->Vec<u8>{
    let mut v=domain.to_vec();v.extend_from_slice(hello);v.extend_from_slice(nonce);v.extend_from_slice(extra);v
}
fn sign(key:&SigningKey,domain:&[u8],h:&[u8;136],n:&[u8;32],extra:&[u8])->[u8;64]{
    key.sign(&msg(domain,h,n,extra)).to_bytes()
}
fn verify(key:&[u8;32],sig:&[u8;64],domain:&[u8],h:&[u8;136],n:&[u8;32],extra:&[u8])->R<()>{
    valida_key(key)?.verify_strict(&msg(domain,h,n,extra),&Signature::from_bytes(sig)).map_err(err)
}
pub fn nonce()->[u8;32]{generate_key().to_bytes()}
fn hello(client:[u8;32],server:[u8;32],n:[u8;32])->[u8;136]{
    let mut h=[0;136];h[..8].copy_from_slice(MAGIC);h[8..40].copy_from_slice(&chain_id());
    h[40..72].copy_from_slice(&client);h[72..104].copy_from_slice(&server);h[104..].copy_from_slice(&n);h
}
fn response_extra(body:&[u8])->[u8;37]{
    let mut x=[0;37];x[0]=GET;x[1..5].copy_from_slice(&(body.len() as u32).to_be_bytes());
    x[5..].copy_from_slice(&Sha256::digest(body));x
}
/// Only calls provide a response body after mutual authentication.
pub fn serve_one(s:&mut TcpStream,remote:SocketAddr,key:&SigningKey,allow:&[Peer],body:&[u8])->R<()>{
    if body.len()>MAX_BODY{return Err("local body too large".into());}
    let remote=match remote{SocketAddr::V4(a) if allowed_ip(*a.ip())=>a,_=>return Err("remote address".into())};
    let start=Instant::now();let end=start+TIME;
    let mut h=[0;136];read(s,&mut h,start+PREAUTH)?;
    let own=key.verifying_key().to_bytes();
    if &h[..8]!=MAGIC||&h[8..40]!=chain_id().as_slice()||&h[72..104]!=own.as_slice()
        ||h[104..].iter().all(|x|*x==0){return Err("hello identity".into());}
    let client:[u8;32]=h[40..72].try_into().unwrap();
    // TCP source port is ephemeral; pin source IP and public key.
    if !allow.iter().any(|p|p.address.ip()==remote.ip()&&p.key==client){return Err("peer not allowed".into());}
    valida_key(&client)?;
    let n=nonce();let proof=sign(key,SERVER,&h,&n,&[]);
    write(s,&n,end)?;write(s,&proof,end)?;
    let mut req=[0;65];read(s,&mut req,end)?;
    if req[0]!=GET{return Err("only GET supported".into());}
    verify(&client,&req[1..].try_into().unwrap(),CLIENT,&h,&n,&req[..1])?;
    eof(s,end)?;
    let extra=response_extra(body);let signature=sign(key,RESPONSE,&h,&n,&extra);
    write(s,&extra[1..5],end)?;write(s,&signature,end)?;write(s,body,end)?;
    s.shutdown(Shutdown::Write).map_err(err)
}
pub fn fetch(p:&Peer,key:&SigningKey)->R<Vec<u8>>{
    if !allowed_ip(*p.address.ip())||p.address.port()==0{return Err("peer address".into());}
    valida_key(&p.key)?;
    let end=Instant::now()+TIME;
    let mut s=TcpStream::connect_timeout(&SocketAddr::V4(p.address),left(end)?).map_err(err)?;
    let h=hello(key.verifying_key().to_bytes(),p.key,nonce());
    write(&mut s,&h,end)?;
    let mut n=[0;32];let mut proof=[0;64];
    read(&mut s,&mut n,end)?;read(&mut s,&mut proof,end)?;
    if n.iter().all(|v|*v==0){return Err("zero nonce".into());}
    verify(&p.key,&proof,SERVER,&h,&n,&[])?;
    let sig=sign(key,CLIENT,&h,&n,&[GET]);
    write(&mut s,&[GET],end)?;write(&mut s,&sig,end)?;
    s.shutdown(Shutdown::Write).map_err(err)?;
    let mut hdr=[0;68];read(&mut s,&mut hdr,end)?;
    let len=u32::from_be_bytes(hdr[..4].try_into().unwrap()) as usize;
    if len>MAX_BODY{return Err("body size".into());}
    let mut body=Vec::new();body.try_reserve_exact(len).map_err(err)?;body.resize(len,0);
    read(&mut s,&mut body,end)?;eof(&mut s,end)?;
    verify(&p.key,&hdr[4..].try_into().unwrap(),RESPONSE,&h,&n,&response_extra(&body))?;
    Ok(body)
}
