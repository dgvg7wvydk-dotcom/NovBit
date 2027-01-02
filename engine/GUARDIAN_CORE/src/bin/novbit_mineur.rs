//! NOVBIT miner, Windows and Linux. Laboratory only, NO MAINNET. It holds no key: rewards go to the address given.
//! The node builds and checks the block; this program only searches the nonce of the 128-byte header.
#![forbid(unsafe_code)]
#[path="novbit_p2p_lab01/wire.rs"] #[allow(dead_code)] mod wire;
#[path="novbit_node01/reseau.rs"] #[allow(dead_code)] mod reseau;
#[path="novbit_node01/client.rs"] #[allow(dead_code)] mod client;
use std::{io::Write,sync::{atomic::{AtomicBool,AtomicU64,Ordering::Relaxed},Mutex},thread,time::{Duration,Instant}};
use novbit_bulletproofs::{block::{hash_header_bytes,HEADER_DOMAIN,HEADER_SIZE},difficulty::Target256,portefeuille01::lire_adresse};
use sha2::{compress256,digest::generic_array::GenericArray};
pub type R<T>=Result<T,String>;
const M:usize=HEADER_DOMAIN.len()+HEADER_SIZE;const _:()=assert!(HEADER_DOMAIN.len()==22&&M==150); // two fixed blocks, then the one with the nonce at bytes 14..22
const DEBUT:[u32;8]=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
/// Same digest as `hash_header_bytes`, with one compression per nonce instead of three.
#[derive(Clone)] struct Travail{id:u64,milieu:[u32;8],fin:[u8;64],cible:[u8;32],bits:u32,hauteur:u64}
impl Travail{
    fn new(id:u64,h:&[u8;HEADER_SIZE])->R<Self>{let mut m=[0;192];m[..22].copy_from_slice(HEADER_DOMAIN);m[22..M].copy_from_slice(h);m[M]=0x80;m[184..].copy_from_slice(&(M as u64*8).to_be_bytes());let mut s=DEBUT;compress256(&mut s,&[*GenericArray::from_slice(&m[..64]),*GenericArray::from_slice(&m[64..128])]);
        let bits=u32::from_le_bytes(h[116..120].try_into().unwrap());Ok(Self{id,milieu:s,fin:m[128..].try_into().unwrap(),cible:Target256::from_compact(bits)?.to_be_bytes(),bits,hauteur:u64::from_le_bytes(h[36..44].try_into().unwrap())})}
    #[inline] fn hache(&self,bloc:&mut GenericArray<u8,sha2::digest::consts::U64>,nonce:u64)->[u32;8]{bloc[14..22].copy_from_slice(&nonce.to_le_bytes());let mut s=self.milieu;compress256(&mut s,std::slice::from_ref(bloc));s}
}
fn octets(s:&[u32;8])->[u8;32]{let mut o=[0;32];for(c,w) in o.chunks_mut(4).zip(s){c.copy_from_slice(&w.to_be_bytes());}o}
/// Searches while `generation` does not move. Returns a nonce, or None.
fn chercher(t:&Travail,mut nonce:u64,pas:u64,generation:&AtomicU64,vue:u64,essais:&AtomicU64)->Option<u64>{let mut b=*GenericArray::from_slice(&t.fin);let haut=u32::from_be_bytes(t.cible[..4].try_into().unwrap());
    loop{for _ in 0..4096{let s=t.hache(&mut b,nonce);if s[0]<=haut&&octets(&s)<=t.cible{return Some(nonce);}nonce=nonce.wrapping_add(pas);}essais.fetch_add(4096,Relaxed);if generation.load(Relaxed)!=vue{return None;}}}
fn debit(n:usize,secs:f64)->f64{let t=Travail::new(0,&{let mut h=[7;128];h[116..120].copy_from_slice(&0x03000001u32.to_le_bytes());h[116..120].copy_from_slice(&0x01010000u32.to_le_bytes());h}).unwrap();let(g,e)=(AtomicU64::new(0),AtomicU64::new(0));let d=Instant::now();thread::scope(|z|{for i in 0..n{let(t,g,e)=(&t,&g,&e);z.spawn(move||chercher(t,i as u64,n as u64,g,0,e));}thread::sleep(Duration::from_secs_f64(secs));g.store(1,Relaxed);});e.load(Relaxed) as f64/d.elapsed().as_secs_f64()}
const USAGE:&str="novbit_mineur, laboratory only, NO MAINNET\n  mine <node-directory> <novlab1... address> [threads=<n>] [blocks=<n>]\n  speed [threads=<n>]     measures this computer, contacts nothing";
fn run(a:&[String])->R<()>{let o=|k:&str|a.iter().find_map(|x|x.strip_prefix(k)?.strip_prefix('='));let n:usize=match o("threads"){Some(x)=>x.parse().map_err(wire::err)?,None=>thread::available_parallelism().map_or(1,|n|n.get())};if n==0||n>1024{return Err("threads".into());}
    match a.get(1).map(String::as_str){
        Some("speed")=>{for k in if n>1{vec![1,n]}else{vec![1]}{println!("{k} thread(s): {:.1} million hashes per second",debit(k,3.0)/1e6);}Ok(())}
        Some("mine") if a.len()>=4=>{let owner=lire_adresse(&a[3])?;let c=client::Client::ouvrir(&a[2])?;let max:u64=o("blocks").unwrap_or("0").parse().map_err(wire::err)?;miner(&c,owner,n,max)}
        _=>Err(USAGE.into())}}
fn miner(c:&client::Client,owner:[u8;32],n:usize,max:u64)->R<()>{
    let(generation,essais,stop)=(AtomicU64::new(0),AtomicU64::new(0),AtomicBool::new(false));let travail:Mutex<Option<Travail>>=Mutex::new(None);let trouve:Mutex<Vec<(u64,u64)>>=Mutex::new(vec![]);let mut mines=0;
    thread::scope(|z|->R<()>{for i in 0..n{let(travail,trouve,generation,essais,stop)=(&travail,&trouve,&generation,&essais,&stop);z.spawn(move||{while !stop.load(Relaxed){let vue=generation.load(Relaxed);let t=travail.lock().unwrap().clone();
            let Some(t)=t else{thread::sleep(Duration::from_millis(20));continue;};if let Some(x)=chercher(&t,i as u64,n as u64,generation,vue,essais){let mut q=trouve.lock().unwrap();if generation.load(Relaxed)==vue{q.push((t.id,x));*travail.lock().unwrap()=None;generation.fetch_add(1,Relaxed);}}}});}
        let(mut sommet,mut quand,mut stat,mut tic,mut muet)=(vec![],Instant::now(),0u64,Instant::now(),0u32);
        let r=(||loop{
            if let Some((id,x))=trouve.lock().unwrap().pop(){let mut q=id.to_le_bytes().to_vec();q.extend(x.to_le_bytes());match c.demander(reseau::SOUMETTRE,&q){Ok(r)=>{mines+=1;println!("BLOCK {} FOUND {}",u64::from_le_bytes(r[..8].try_into().unwrap()),wire::hex(&r[8..]));if max>0&&mines>=max{return Ok(());}}Err(e)=>println!("BLOCK NOT ACCEPTED ({e})")}sommet.clear();}
            match c.demander(reseau::SOMMET,&[]){Ok(s)=>{muet=0;let bouge=s.get(8..40)!=Some(&sommet[..]);
                if bouge||quand.elapsed()>Duration::from_secs(15){match c.demander(reseau::MODELE,&owner){Ok(m) if m.len()==136=>{let h:[u8;128]=m[8..].try_into().unwrap();let mut t=Travail::new(u64::from_le_bytes(m[..8].try_into().unwrap()),&h)?;t.id=u64::from_le_bytes(m[..8].try_into().unwrap());
                    if octets(&t.hache(&mut GenericArray::clone_from_slice(&t.fin),42))!={let mut k=h;k[120..].copy_from_slice(&42u64.to_le_bytes());hash_header_bytes(&k)}{return Err("internal hash check failed".to_string());}
                    sommet=h[44..76].to_vec();*travail.lock().unwrap()=Some(t);trouve.lock().unwrap().clear();generation.fetch_add(1,Relaxed);quand=Instant::now();}Ok(_)=>return Err("node answer".to_string()),Err(e)=>println!("NO TEMPLATE ({e})")}}}
                Err(_)=>{muet+=1;if muet==1{println!("NODE UNREACHABLE, waiting; mining paused");*travail.lock().unwrap()=None;generation.fetch_add(1,Relaxed);sommet.clear();}if max>0&&muet>100{return Err("node unreachable".to_string());}}}
            if tic.elapsed()>Duration::from_secs(10){let e=essais.load(Relaxed);if let Some(t)=&*travail.lock().unwrap(){println!("{:.1} MH/s  height {}  difficulty {:08x}  blocks found {mines}",(e-stat) as f64/tic.elapsed().as_secs_f64()/1e6,t.hauteur,t.bits);}stat=e;tic=Instant::now();}
            let _=std::io::stdout().flush();thread::sleep(Duration::from_millis(if muet>0{1000}else{100}));
        })();stop.store(true,Relaxed);generation.fetch_add(1,Relaxed);r})
}
fn main(){let a:Vec<String>=std::env::args().collect();if let Err(e)=run(&a){eprintln!("{e}");std::process::exit(1);}}
#[cfg(test)] mod tests{use super::*;
    #[test] fn meme_hachage_que_le_consensus(){let mut h=[0u8;128];for r in 0..500u64{for(i,b) in h.iter_mut().enumerate(){*b=(r*31+i as u64*17+r*i as u64) as u8;}h[116..120].copy_from_slice(&0x2000ffffu32.to_le_bytes());let t=Travail::new(1,&h).unwrap();for n in [0,1,r,u64::MAX-r]{let mut k=h;k[120..].copy_from_slice(&n.to_le_bytes());assert_eq!(octets(&t.hache(&mut GenericArray::clone_from_slice(&t.fin),n)),hash_header_bytes(&k));}}}
    #[test] fn nonce_trouve_est_un_vrai_travail(){let mut h=[9u8;128];h[116..120].copy_from_slice(&0x1f00ffffu32.to_le_bytes());let t=Travail::new(1,&h).unwrap();let n=chercher(&t,3,7,&AtomicU64::new(0),0,&AtomicU64::new(0)).unwrap();h[120..].copy_from_slice(&n.to_le_bytes());assert!(novbit_bulletproofs::consensus::valid_work(&hash_header_bytes(&h),0x1f00ffff));assert_eq!(chercher(&Travail{cible:[0;32],..t},0,1,&AtomicU64::new(1),0,&AtomicU64::new(0)),None);}
}
