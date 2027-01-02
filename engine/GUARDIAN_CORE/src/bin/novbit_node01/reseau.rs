//! Protocol 2: one authenticated, signed and bounded request per connection. Pinned laboratory peers only.
//! The pinned Ed25519 allowlist is NOT a public-network design: open discovery, eclipse and quantum resistance remain to be done.
use std::{io::Write,net::{SocketAddr,TcpStream,Shutdown},time::{Duration,Instant}};
use ed25519_dalek::{Signature,Signer,SigningKey};
use sha2::{Digest,Sha256};
use super::{wire::{self,err,eof,left,nonce,read,write,Peer},R};
pub const MAX_REPONSE:usize=4*1024*1024;pub const MAX_DEMANDE:usize=1024*1024+4096;
const MAGIC:&[u8;8]=b"NVBPEER2";
const S:&[u8]=b"NOVBIT-NODE-SERVER-V2\0";const C:&[u8]=b"NOVBIT-NODE-REQUEST-V2\0";const P:&[u8]=b"NOVBIT-NODE-RESPONSE-V2\0";
pub const SOMMET:u8=1;pub const FOURCHE:u8=2;pub const PLAGE:u8=3;pub const TX:u8=4;pub const ANNONCE:u8=5;pub const PAIRS:u8=6;pub const ENTETES:u8=7;pub const REMISE:u8=8;pub const MAX_REMISE:usize=4*1024*1024;pub const MAX_ENTETES:usize=2000;
/// Local programs only (miner, wallet): never answered to a network peer.
pub const MODELE:u8=16;pub const SOUMETTRE:u8=17;pub const PIECES:u8=18;pub const STATUT:u8=19;pub const EXAMEN:u8=20;pub const LOCALES:u8=16;
pub const MAX_ANNONCE:usize=1000;
fn m(d:&[u8],h:&[u8;136],n:&[u8;32],op:u8,corps:&[u8])->Vec<u8>{let mut v=d.to_vec();v.extend(h);v.extend(n);v.push(op);v.extend((corps.len() as u64).to_le_bytes());v.extend(Sha256::digest(corps));v}
fn ok(k:&[u8;32],g:&[u8;64],x:&[u8])->R<()>{wire::valida_key(k)?.verify_strict(x,&Signature::from_bytes(g)).map_err(err)}
pub fn demander(p:&Peer,cle:&SigningKey,op:u8,corps:&[u8],delai:Duration)->R<Vec<u8>>{
    if corps.len()>if op==REMISE{MAX_REMISE}else{MAX_DEMANDE}{return Err("request limit".into());}
    let fin=Instant::now()+delai;let mut s=TcpStream::connect_timeout(&SocketAddr::V4(p.address),left(fin)?).map_err(err)?;s.set_nodelay(true).map_err(err)?;
    let mut h=[0;136];h[..8].copy_from_slice(MAGIC);h[8..40].copy_from_slice(&wire::chain_id());h[40..72].copy_from_slice(&cle.verifying_key().to_bytes());h[72..104].copy_from_slice(&p.key);h[104..].copy_from_slice(&nonce());
    write(&mut s,&h,fin)?;let mut n=[0;32];let mut g=[0;64];read(&mut s,&mut n,fin)?;read(&mut s,&mut g,fin)?;ok(&p.key,&g,&m(S,&h,&n,0,&[]))?;
    let mut t=vec![op];t.extend((corps.len() as u32).to_le_bytes());t.extend(cle.sign(&m(C,&h,&n,op,corps)).to_bytes());write(&mut s,&t,fin)?;write(&mut s,corps,fin)?;s.shutdown(Shutdown::Write).map_err(err)?;
    let mut r=[0;68];read(&mut s,&mut r,fin)?;let l=u32::from_le_bytes(r[..4].try_into().unwrap())as usize;if l>MAX_REPONSE{return Err("response limit".into());}
    let mut b=vec![0;l];read(&mut s,&mut b,fin)?;eof(&mut s,fin)?;ok(&p.key,&r[4..].try_into().unwrap(),&m(P,&h,&n,op,&b))?;Ok(b)
}
/// Authenticates completely, inside a short absolute deadline, before reading a request body or doing any work.
pub fn servir(s:&mut TcpStream,de:SocketAddr,cle:&SigningKey,pairs:&[Peer],ouvert:bool,traiter:impl FnOnce(&Peer,u8,Vec<u8>)->R<Vec<u8>>)->R<()>{
    let t0=Instant::now();let court=t0+Duration::from_secs(5);let fin=t0+Duration::from_secs(60);s.set_nodelay(true).map_err(err)?;
    let mut h=[0;136];read(s,&mut h,court)?;let moi=cle.verifying_key().to_bytes();
    if &h[..8]!=MAGIC||h[8..40]!=wire::chain_id()||h[72..104]!=moi{return Err("identity".into());}
    let pair=pairs.iter().find(|p|p.key==h[40..72]&&de.ip()==std::net::IpAddr::V4(*p.address.ip())).cloned();
    // open network: any key may ask, within the limits of its address; its key still signs every request
    let pair=match(pair,de){(Some(p),_)=>p,(None,SocketAddr::V4(a)) if ouvert&&wire::allowed_ip(*a.ip())=>Peer{address:std::net::SocketAddrV4::new(*a.ip(),0),key:h[40..72].try_into().unwrap()},_=>return Err("peer not allowed".into())};
    let n=nonce();write(s,&n,court)?;write(s,&cle.sign(&m(S,&h,&n,0,&[])).to_bytes(),court)?;
    let mut t=[0;69];read(s,&mut t,court)?;let(op,l)=(t[0],u32::from_le_bytes(t[1..5].try_into().unwrap())as usize);
    if l>match op{TX=>MAX_DEMANDE,EXAMEN=>MAX_DEMANDE,ANNONCE=>32*MAX_ANNONCE,REMISE if ouvert=>MAX_REMISE,_=>4096}{return Err("request limit".into());}
    let mut b=vec![0;l];read(s,&mut b,fin)?;ok(&pair.key,&t[5..].try_into().unwrap(),&m(C,&h,&n,op,&b))?;eof(s,fin)?;
    let r=traiter(&pair,op,b)?;if r.len()>MAX_REPONSE{return Err("response limit".into());}
    // validation work of the request is not charged to the peer's transmission deadline
    let fin=Instant::now()+Duration::from_secs(60);
    write(s,&(r.len() as u32).to_le_bytes(),fin)?;write(s,&cle.sign(&m(P,&h,&n,op,&r)).to_bytes(),fin)?;write(s,&r,fin)?;s.flush().map_err(err)?;s.shutdown(Shutdown::Write).map_err(err)
}
