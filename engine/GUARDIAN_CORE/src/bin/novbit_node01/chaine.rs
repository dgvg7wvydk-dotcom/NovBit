//! Durable active chain. Every block goes through `ConsensusState`; nothing here decides validity.
//! `chain.dat`: append-only records  kind u8 | length u64 LE | sha256(kind|length|payload) | payload
//!   kind 0: one block that extends the tip.   kind 1: one whole reorganisation in a single record (LAB1 to LAB3; still read, no longer written).
//!   kind 2: one block of a competing branch, not active yet.   kind 3: fork height u64 | number u32 | last hash: the pending blocks become the chain.
//!   kind 4: fork height u64: start of a branch; the pending blocks of an abandoned one are forgotten.
//!   Pending blocks may be acknowledged piece by piece, between two extensions: they mean nothing until kind 3, which is a single small record.
//! `chain.fin`: the acknowledged length, two checksummed slots written in turn, always AFTER the record is durable.
//!   Bytes beyond it were never acknowledged: an interrupted write, removed. Any defect before it is damage: refused, never repaired silently.
//!   Kinds 2 to 4 that never became the chain, and blocks replaced since, are dead weight. Beyond a bound the file is rewritten with the active blocks only
//!   (`Tassement`). `chain.new`: the rewritten file being prepared. `chain.swap`: what identifies it, `Marque`.
//!   It STAYS after the replacement: at every start the file really installed is recognised by its digest, whatever the acknowledgement says. Nothing is
//!   deduced from a missing file, nor from a number alone: a power cut may undo a rename and keep what was written after it.
//! `chain.lock`: one single program at a time in this directory, even while `chain.dat` is being replaced.
//! `state-<height>.snp`: local copy of a state validated by this node, to start quickly. Never sent, never accepted from a peer.
use std::{collections::{BTreeMap,BTreeSet,HashMap,VecDeque},fs::{self,File,OpenOptions},io::{BufReader,Read,Seek,SeekFrom,Write},path::{Path,PathBuf},sync::Arc};
#[cfg(test)] use std::sync::{atomic::{AtomicI64,Ordering}};
use novbit_bulletproofs::{block::{Block,BlockHeader,HEADER_SIZE},block_codec_r1c11a::{decode_block,encode_block},
    consensus::{valid_work,BlockUndo,ConsensusState},difficulty::{DifficultyState,Target256,Work320},transaction::SignedTransaction,transaction_intent::Id};
use sha2::{Digest,Sha256};
use super::R;
#[cfg(any(feature="hybride01",feature="preuves_agregees"))] pub const MAX_BLOC:usize=novbit_bulletproofs::block_codec_r1c11a::MAX_VALID_ENCODED_BLOCK;
#[cfg(not(any(feature="hybride01",feature="preuves_agregees")))] pub const MAX_BLOC:usize=novbit_bulletproofs::block_codec_r1c11a::MAX_ENCODED_BLOCK;
const MAGIC:&[u8;8]=b"NVBNODE1";
const TETE:usize=8+32+32+8;const REC:usize=1+8+32;const FENTE:usize=8+8+32;
/// Bound of the old single-record reorganisation (kind 1), only to read LAB1 to LAB3 files.
const MAX_BRANCHE:usize=512*1024*1024;
/// Undo receipts kept in memory: a reorganisation of at most this depth replays nothing.
const RECUS:usize=if cfg!(test){20}else{256};
/// One difficulty state kept every so many heights: a header check never starts again from the base.
const PAS_DIFFICULTE:usize=64;
/// Transactions of a replaced branch offered again to the pool: the oldest first, up to this many bytes. The others stay in the wallets.
const MAX_ANNULEES:usize=64*1024*1024;
const MORCEAU:usize=if cfg!(test){4096}else{4*1024*1024};
/// Dead bytes tolerated in the chain file: this, or a quarter of the active blocks if that is more. A heavier branch is NEVER refused for that reason:
/// the file is rewritten afterwards.
pub const MAX_MORTS:u64=if cfg!(test){1024*1024}else{256*1024*1024};
const BRANCHE_ABIMEE:&str="the temporary file of a branch was altered: branch abandoned, chain untouched";
#[cfg(test)] thread_local!{pub static ADDITIONS:std::cell::Cell<u64>=const{std::cell::Cell::new(0)};pub static CHUTE:std::cell::Cell<u32>=const{std::cell::Cell::new(0)};}
pub const ALTERE:&str="a snapshot was altered while the node was running";
/// Impossible by construction. A panic poisons the node lock: the process stops instead of serving a doubtful state.
const RECU:&str="undo receipt out of order";
/// Blocks whose transaction identifiers stay known, so that a repeated old transaction is recognised.
const RECENTS:usize=2016;
const PAS_INSTANTANE:u64=if cfg!(test){40}else{500};

/// Reads and writes at a given place, on one shared handle: a long reading needs no lock, and Windows keeps its exclusive file lock.
fn lire_a(f:&File,mut o:&mut [u8],mut a:u64)->std::io::Result<()>{while !o.is_empty(){#[cfg(unix)] let n=std::os::unix::fs::FileExt::read_at(f,o,a)?;#[cfg(windows)] let n=std::os::windows::fs::FileExt::seek_read(f,o,a)?;if n==0{return Err(std::io::ErrorKind::UnexpectedEof.into());}o=&mut o[n..];a+=n as u64;}Ok(())}
fn ecrire_a(f:&File,mut o:&[u8],mut a:u64)->std::io::Result<()>{while !o.is_empty(){#[cfg(unix)] let n=std::os::unix::fs::FileExt::write_at(f,o,a)?;#[cfg(windows)] let n=std::os::windows::fs::FileExt::seek_write(f,o,a)?;if n==0{return Err(std::io::ErrorKind::WriteZero.into());}o=&o[n..];a+=n as u64;}Ok(())}
/// The only door to the disk for writes. Tests make its n-th operation fail half way.
struct Disque{f:Arc<File>,#[cfg(test)] panne:Panne}
#[cfg(test)] pub type Panne=Arc<AtomicI64>;
impl Disque{
    fn new(f:File)->Self{Self{f:Arc::new(f),#[cfg(test)] panne:Panne::default()}}
    fn nouveau(&self,f:File)->Self{Self{f:Arc::new(f),#[cfg(test)] panne:self.panne.clone()}}
    /// A step that is not a write: rename, small file.
    fn pas(&self)->R<()>{etape();if self.garde().map_err(e)?{Ok(())}else{Err("injected".into())}}
    fn garde(&self)->std::io::Result<bool>{#[cfg(test)]{if self.panne.load(Ordering::SeqCst)>0&&self.panne.fetch_sub(1,Ordering::SeqCst)==1{return Ok(false);}}Ok(true)}
    fn ecrire(&mut self,a:u64,o:&[u8])->std::io::Result<()>{if !self.garde()?{let _=ecrire_a(&self.f,&o[..o.len()/2],a);return Err(std::io::Error::other("injected"));}ecrire_a(&self.f,o,a)}
    fn sync(&mut self)->std::io::Result<()>{if !self.garde()?{return Err(std::io::Error::other("injected"));}self.f.sync_data()}
}
/// `genre` and `somme`: the checksum of its record, so that every later reading is compared with what was verified.
#[derive(Clone,Copy)] pub struct Place{genre:u8,somme:Id,hash:Id,debut:u64,long:usize,temps:u64,bits:u32,travail:Work320}
type Comptes=HashMap<Id,BTreeSet<Id>>;
#[cfg_attr(not(feature="hybride01"),allow(dead_code))]
pub struct Chaine{_verrou:File,dossier:PathBuf,base:ConsensusState,etat:ConsensusState,actifs:Vec<Place>,difficultes:Vec<DifficultyState>,hauteurs:HashMap<Id,u64>,recus:VecDeque<(BlockUndo,u64)>,
    /// Unspent coins by owner: a wallet request costs its own answer, never the size of the whole state.
    comptes:Comptes,
    recents:VecDeque<Vec<Id>>,confirmees:HashMap<Id,u64>,crees:u64,f:Disque,g:Disque,fin:u64,seq:u64,arret:Option<String>,pub queue_retiree:u64,pub reorganisations:u64,
    /// Snapshots written by THIS process from a state it had fully verified: height, tip, digest of the bytes. A file found on the disk is never used.
    prouves:BTreeMap<u64,(Id,Id)>,photo:Option<Photo>}
/// To be written without the lock.
pub struct Photo{h:u64,sommet:Id,octets:Vec<u8>,dossier:PathBuf}
impl Photo{pub fn deposer(&self)->R<()>{let(t,p)=(self.dossier.join("state.tmp"),self.dossier.join(format!("state-{}.snp",self.h)));let mut f=File::create(&t).map_err(e)?;f.write_all(&self.octets).map_err(e)?;f.sync_all().map_err(e)?;drop(f);fs::rename(&t,&p).map_err(e)?;sync_dossier(&self.dossier)}}
#[derive(Debug,PartialEq,Eq)]
pub enum Suite{Inchangee,Prolongee(usize),Reorganisee{profondeur:u64,annulees:usize}}
/// Result of an adoption: what happened, blocks now active, transactions of the blocks that left the chain.
pub struct Adoption{pub suite:Suite,pub blocs:Vec<Block>,pub annulees:Vec<SignedTransaction>}

fn e<T:std::fmt::Debug>(x:T)->String{format!("{x:?}")}
fn somme(genre:u8,long:u64,corps:&[u8])->[u8;32]{let mut h=Sha256::new();h.update([genre]);h.update(long.to_le_bytes());h.update(corps);h.finalize().into()}
fn travail(bits:u32)->R<Work320>{Target256::from_compact(bits).map_err(e)?.work().map_err(e)}
fn plus(a:Work320,bits:u32)->R<Work320>{#[cfg(test)] ADDITIONS.with(|x|x.set(x.get()+1));a.checked_add(travail(bits)?).ok_or("work overflow".into())}
fn lire(o:&[u8])->R<Block>{decode_block(o).map_err(e)}
/// Header at its fixed place in an encoded block, with its real proof of work. The body is not looked at.
fn entete(o:&[u8])->R<(BlockHeader,Id)>{let h=BlockHeader::from_bytes(o.get(9..9+HEADER_SIZE).ok_or("short block")?.try_into().unwrap());let id=h.hash();if !valid_work(&id,h.bits){return Err("stored proof of work".into());}Ok((h,id))}
/// Linux: a rename is durable after this. Windows documents no such promise: the directory is flushed when the system accepts it, a refusal is not an error,
/// and nothing here relies on it (see `reprendre`).
fn sync_dossier(_d:&Path)->R<()>{#[cfg(unix)] File::open(_d).and_then(|d|d.sync_all()).map_err(e)?;#[cfg(windows)]{let _=vider_dossier_windows(_d);}Ok(())}
#[cfg(windows)] pub fn vider_dossier_windows(d:&Path)->std::io::Result<()>{use std::os::windows::fs::OpenOptionsExt;const FILE_FLAG_BACKUP_SEMANTICS:u32=0x0200_0000;OpenOptions::new().read(true).write(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(d)?.sync_all()}
fn fente(seq:u64,fin:u64)->Vec<u8>{let mut v=seq.to_le_bytes().to_vec();v.extend(fin.to_le_bytes());let h=Sha256::digest([b"NVBFIN01".as_slice(),&v].concat());v.extend(h);v}
fn lire_fin(o:&[u8])->Option<(u64,u64)>{o.chunks(FENTE).filter(|c|c.len()==FENTE).filter_map(|c|{let(s,f)=(u64::from_le_bytes(c[..8].try_into().ok()?),u64::from_le_bytes(c[8..16].try_into().ok()?));(fente(s,f)==c).then_some((s,f))}).max()}
fn tete(base:&ConsensusState)->Vec<u8>{let mut t=MAGIC.to_vec();t.extend(novbit_bulletproofs::block::network_id(novbit_bulletproofs::transaction_intent::NETWORK));t.extend(base.tip());t.extend(base.height().to_le_bytes());t}
/// Length bound BEFORE any allocation, for both record kinds.
fn borne(genre:u8,long:u64)->R<usize>{let m=match genre{0|2=>MAX_BLOC,1=>MAX_BRANCHE,3=>44,4=>8,_=>return Err("unknown record kind".into())};if long==0||long>m as u64{return Err("record length limit".into());}Ok(long as usize)}
/// One record at `a`, wholly inside the acknowledged length. Every failure is damage.
fn enregistrement(f:&mut File,a:u64,fin:u64)->R<(u8,Vec<u8>,Id)>{
    if fin-a<REC as u64{return Err("incomplete record".into());}f.seek(SeekFrom::Start(a)).map_err(e)?;let mut t=[0;REC];f.read_exact(&mut t).map_err(e)?;
    let long=u64::from_le_bytes(t[1..9].try_into().unwrap());let n=borne(t[0],long)?;if long>fin-a-REC as u64{return Err("record longer than the acknowledged file".into());}
    let mut c=vec![0;n];f.read_exact(&mut c).map_err(e)?;if somme(t[0],long,&c)!=t[9..]{return Err("record checksum".into());}Ok((t[0],c,t[9..].try_into().unwrap()))
}
fn decouper(c:&[u8])->R<(u64,Vec<(usize,usize)>)>{
    let pris=|d:usize,n:usize|c.get(d..d+n).ok_or("reorganisation record".to_string());
    let fourche=u64::from_le_bytes(pris(0,8)?.try_into().unwrap());let n=u32::from_le_bytes(pris(8,4)?.try_into().unwrap());
    let mut d=12;let mut v=vec![];for _ in 0..n{let l=u32::from_le_bytes(pris(d,4)?.try_into().unwrap())as usize;if l>MAX_BLOC{return Err("record length limit".into());}pris(d+4,l)?;v.push((d+4,l));d+=4+l;}
    if d!=c.len()||v.is_empty(){return Err("reorganisation record".into());}Ok((fourche,v))
}
/// First pass: checksums, links, proof of work, and STRICTLY more work for each stored reorganisation. No state yet.
fn parcourir(f:&mut File,base:&ConsensusState,fin:u64)->Result<(Vec<Place>,u64),(u64,String)>{
    let mut v:Vec<Place>=vec![];let(mut a,mut reorg)=(TETE as u64,0);let mut attente:Vec<(BlockHeader,Place)>=vec![];let mut annoncee:Option<u64>=None;
    while a<fin{(||{let(genre,c,s)=enregistrement(f,a,fin)?;let debut=a+REC as u64;let place=|(d,l):(usize,usize)|{let(h,id)=entete(&c[d..d+l])?;let(genre,somme)=if genre==1{(0,somme(0,l as u64,&c[d..d+l]))}else{(genre,s)};Ok::<_,String>((h.clone(),Place{genre,somme,hash:id,debut:debut+d as u64,long:l,temps:h.timestamp,bits:h.bits,travail:Work320::ZERO}))};
        match genre{2=>attente.push(place((0,c.len()))?),4=>{annoncee=Some(u64::from_le_bytes(c[..].try_into().map_err(|_|"branch start")?));attente.clear();}_=>{
        let(fourche,neufs)=match genre{0=>(base.height()+v.len() as u64,vec![place((0,c.len()))?]),1=>{let(k,p)=decouper(&c)?;(k,p.into_iter().map(place).collect::<R<Vec<_>>>()?)}
            _=>{if c.len()!=44||annoncee.take().is_some_and(|f|f.to_le_bytes()!=c[..8])||u32::from_le_bytes(c[8..12].try_into().unwrap())as usize!=attente.len()||attente.last().is_none_or(|x|x.1.hash!=c[12..]){return Err("reorganisation record".into());}(u64::from_le_bytes(c[..8].try_into().unwrap()),std::mem::take(&mut attente))}};
        let k=fourche.checked_sub(base.height()).filter(|k|*k<=v.len() as u64&&(genre==0||*k<v.len() as u64)).ok_or("stored fork point")?as usize;
        let(mut avant,mut total)=if k==0{(base.tip(),Work320::ZERO)}else{(v[k-1].hash,v[k-1].travail)};let perdu=v.last().map_or(Work320::ZERO,|p|p.travail);
        let mut w=vec![];for(i,(h,mut p)) in neufs.into_iter().enumerate(){if h.previous!=avant||h.height!=fourche+1+i as u64{return Err("stored block link".to_string());}avant=p.hash;total=plus(total,h.bits)?;p.travail=total;w.push(p);}
        if genre!=0{if total<=perdu{return Err("stored reorganisation without strictly more work".into());}reorg+=1;}
        v.truncate(k);v.extend(w);}}a=debut+c.len() as u64;Ok(())})().map_err(|x|(a,x))?;}
    Ok((v,reorg)) // pending blocks at the end: a branch that never became the chain
}
/// The real difficulty rule on the stored headers, whatever the snapshot says: one state every PAS_DIFFICULTE heights.
fn difficultes(base:&ConsensusState,v:&[Place],now:u64)->R<Vec<DifficultyState>>{let mut d=base.difficulty_state().clone();let mut r=vec![d.clone()];for(i,p) in v.iter().enumerate(){d.accept(base.height()+1+i as u64,p.temps,p.bits,now).map_err(e)?;if (i+1)%PAS_DIFFICULTE==0{r.push(d.clone());}}Ok(r)}
fn comptes(s:&ConsensusState)->Comptes{let mut c=Comptes::new();for o in s.ledger().unspent_outputs(){c.entry(o.output.owner).or_default().insert(o.id);}c}

/// Headers received from a peer, checked as they come, without any lock and without going back to the base.
pub struct Controle{d:DifficultyState,avant:Id,h:u64,pub travail:Work320}
impl Controle{
    pub fn avancer(&mut self,v:&[BlockHeader],now:u64)->R<()>{for h in v{if h.previous!=self.avant||h.height!=self.h+1||h.network_id!=novbit_bulletproofs::block::network_id(novbit_bulletproofs::transaction_intent::NETWORK){return Err("header links".into());}
        #[cfg(feature="hybride01")] novbit_bulletproofs::mises_a_niveau::controler_version(h.height,h.version)?;
        #[cfg(test)] CONTROLES.with(|x|x.set(x.get()+1));
        self.d.accept(h.height,h.timestamp,h.bits,now).map_err(e)?;self.avant=h.hash();self.h+=1;if !valid_work(&self.avant,h.bits){return Err("header proof of work".into());}self.travail=plus(self.travail,h.bits)?;}Ok(())}
}
#[cfg(test)] thread_local!{pub static CONTROLES:std::cell::Cell<u64>=const{std::cell::Cell::new(0)};}
/// A bounded branch: disk for one, never two at a time (see `Cadre::branche`).
pub const MAX_BRANCHE_DISQUE:u64=if cfg!(test){1024*1024}else{32*1024*1024*1024};
struct Fait{place:Place,ids:Vec<Id>}
/// A competing branch, validated block by block on a state of its own, stored on disk as it comes. The active chain is not touched.
pub struct Branche{fourche:u64,socle:Id,etat:ConsensusState,crees:u64,
    /// R-19: work of its own blocks, added once per block, without the lock.
    travail:Work320,f:File,chemin:PathBuf,long:u64,faits:Vec<Fait>,recus:VecDeque<(BlockUndo,u64)>,comptes:Comptes,
    /// Blocks already copied to the chain file, still without any effect; None before the start record.
    copies:Option<usize>,annulees:Vec<SignedTransaction>,relues:Vec<Id>}
impl Drop for Branche{fn drop(&mut self){let _=fs::remove_file(&self.chemin);}}
/// What a branch needs from the active chain, taken quickly under the lock. Reading a snapshot and replaying up to the fork happen afterwards, without it.
pub struct Depart{fourche:u64,socle:Id,etat:ConsensusState,crees:u64,photo:Option<(PathBuf,Id)>,reste:Vec<Place>,f:Arc<File>,dossier:PathBuf}
/// S-04: the bytes read again are the ones that were verified, or nothing.
fn relire(f:&File,p:&Place)->R<Vec<u8>>{let mut v=vec![0;p.long];lire_a(f,&mut v,p.debut).map_err(e)?;fidele(&v,p)?;Ok(v)}
fn fidele(o:&[u8],p:&Place)->R<()>{if o.len()!=p.long||somme(p.genre,o.len() as u64,o)!=p.somme||entete(o).ok().is_none_or(|x|x.1!=p.hash){return Err(ABIME.into());}Ok(())}
pub const ABIME:&str="a block read again from the disk is not the one that was verified: check the disk";
impl Depart{
    pub fn ouvrir(mut self,now:u64)->R<Branche>{
        #[cfg(feature="hybride01")] if let Some((p,controle))=&self.photo{ // the very bytes this process wrote from a state it had itself verified, or nothing
            let o=fs::read(p).map_err(e)?;if Sha256::digest(&o)[..]!=controle[..]{return Err(ALTERE.into());}let(k,x)=lire_photo(&o)?;self.etat=ConsensusState::import_snapshot(x,novbit_bulletproofs::money::HISTORICAL_SUPPLY).map_err(e)?;self.crees=k;}
        for p in &self.reste{let b=lire(&relire(&self.f,p)?)?;self.etat.apply_block(&b,now).map_err(e)?;self.crees+=sorties(&b);}
        let mut n=0u32;let(f,chemin)=loop{let c=self.dossier.join(format!("branch-{n}.tmp"));match OpenOptions::new().read(true).write(true).create_new(true).open(&c){Ok(f)=>break(f,c),Err(x) if x.kind()==std::io::ErrorKind::AlreadyExists&&n<64=>n+=1,Err(x)=>return Err(e(x))}};
        Ok(Branche{fourche:self.fourche,socle:self.socle,etat:self.etat,crees:self.crees,travail:Work320::ZERO,f,chemin,long:0,faits:vec![],recus:VecDeque::new(),comptes:Comptes::new(),copies:None,annulees:vec![],relues:vec![]})}
}
impl Branche{
    /// Full consensus on the side state, then the disk. A false block is found at once, not after the whole download.
    pub fn ajouter(&mut self,b:&Block,now:u64)->R<()>{let o=encode_block(b).map_err(e)?;let long=o.len() as u64;borne(2,long)?;if self.long+REC as u64+long>MAX_BRANCHE_DISQUE{return Err("branch larger than the disk allowed for one".into());}let u=self.etat.apply_block_undo(b,now).map_err(e)?;let travail=plus(self.travail,b.bits)?;let controle=somme(2,long,&o);let mut t=vec![2];t.extend(long.to_le_bytes());t.extend(controle);t.extend(&o);ecrire_a(&self.f,&t,self.long).map_err(|x|format!("branch file: {x}"))?;
        self.travail=travail;self.faits.push(Fait{place:Place{genre:2,somme:controle,hash:b.hash,debut:self.long+REC as u64,long:o.len(),temps:b.timestamp,bits:b.bits,travail:Work320::ZERO},ids:identifiants(b)});if self.faits.len()>RECENTS{let i=self.faits.len()-1-RECENTS;self.faits[i].ids=vec![];}
        self.long+=t.len() as u64;self.crees+=sorties(b);self.recus.push_back((u,sorties(b)));if self.recus.len()>RECUS{self.recus.pop_front();}Ok(())}
    /// Work done before the lock: the index of the new state.
    pub fn finir(&mut self){self.comptes=comptes(&self.etat);}
    /// Transactions of the blocks to be replaced, oldest first, up to MAX_ANNULEES: read from the disk without the lock.
    pub fn relire_annulees(&mut self,v:Vec<Place>,f:&File)->R<()>{let mut poids=0;for p in v{poids+=p.long;if poids<=MAX_ANNULEES{self.annulees.extend(lire(&relire(f,&p)?)?.transactions);}self.relues.push(p.hash);}Ok(())}
    /// Bytes counted while they were written.
    #[cfg(test)] pub fn taille(&self)->u64{self.long}
    #[cfg(test)] pub fn fourche(&self)->u64{self.fourche}
    pub fn annulees(&self)->&[SignedTransaction]{&self.annulees}
    pub fn oublier_annulees(&mut self){self.annulees.clear();self.relues.clear();}
}
/// Chain file rewritten with the active blocks only. Nothing in it is trusted: each block is compared with what was verified, then the whole file is read again.
pub struct Tassement{chemin:PathBuf,f:Disque,source:Option<Arc<File>>,base:ConsensusState,long:u64,places:Vec<Place>,somme:Sha256,fait:bool,#[cfg(test)] fausse:bool}
impl Tassement{
    pub fn copier(&mut self,l:&[Place])->R<()>{let s=self.source.clone().ok_or("source")?;let mut b=vec![];let mut a=self.long;for p in l{#[allow(unused_mut)] let mut o=relire(&s,p)?;let long=o.len() as u64;let k=somme(0,long,&o);#[cfg(test)] if self.fausse{let i=o.len()-3;o[i]^=1;}b.push(0);b.extend(long.to_le_bytes());b.extend(k);b.extend(&o);self.places.push(Place{genre:0,somme:k,debut:self.long+REC as u64,..*p});self.long+=REC as u64+long;if b.len()>=MORCEAU{self.somme.update(&b);self.f.ecrire(a,&b).map_err(e)?;a=self.long;b.clear();}}if !b.is_empty(){self.somme.update(&b);self.f.ecrire(a,&b).map_err(e)?;}Ok(())}
    /// The next copies are damaged after their checksum was computed.
    #[cfg(test)] pub fn fausser_la_suite(&mut self){self.fausse=true;}
    pub fn verifier(&mut self)->R<()>{self.f.sync().map_err(e)?;let mut f=self.f.f.try_clone().map_err(e)?;let(v,_)=parcourir(&mut f,&self.base,self.long).map_err(|x|format!("rewritten file, byte {}: {}",x.0,x.1))?;if v.len()!=self.places.len()||v.iter().zip(&self.places).any(|(a,b)|(a.hash,a.debut,a.long,a.travail,a.genre,a.somme)!=(b.hash,b.debut,b.long,b.travail,b.genre,b.somme)){return Err("rewritten file differs".into());}Ok(())}
}
impl Drop for Tassement{fn drop(&mut self){if !self.fait{let _=fs::remove_file(&self.chemin);}}}
/// At once or never.
fn exclusif(f:&File)->R<()>{
    // Linux: between its birth and its own program, a child holds a copy of every open file, so of every lock, of the tests that run beside its parent.
    #[cfg(test)] let _aucune=NAISSANCE.read().unwrap_or_else(|x|x.into_inner());
    f.try_lock().map_err(|_|"chain file already used by another process".to_string())}
/// Tests only: written by the one that starts a child, read by the ones that take a lock. No waiting, no second try: the two never happen together.
#[cfg(test)] pub static NAISSANCE:std::sync::RwLock<()>=std::sync::RwLock::new(());
/// Taken before anything else, kept as long as the chain is open. The system frees it if the program dies.
fn verrouiller(d:&Path)->R<File>{let f=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(d.join("chain.lock")).map_err(e)?;exclusif(&f)?;Ok(f)}
/// At every start, before anything else. The mark names one file, the acknowledgement another perhaps: both must agree with the bytes that are there.
/// Everything that is not in this table is refused, and not one byte is changed. Safe to repeat after any interruption.
///   file                 acknowledgement                      meaning
///   the new one          its number or a later one, long enough   installed, perhaps extended since: the mark stays
///   the new one exactly  the one before                       renamed, not acknowledged yet: acknowledged now
///   the old one, whole   the one before                       never renamed: the mark goes
///   the old one, whole   the new one, the one before in the other slot   the rename was lost (power cut): acknowledged again as it was, the mark goes
fn reprendre(d:&Path)->R<()>{let(n,s,q,p)=(d.join("chain.new"),d.join("chain.swap"),d.join("chain.fin"),d.join("chain.dat"));
    if s.exists(){let garder=match Marque::lire(&fs::read(&s).map_err(e)?){
            None=>if n.exists(){false}else{return Err(AMBIGU.into());} // cut while it was being written: `chain.new` still has its name, the rename never happened
            Some(m)=>{let mut o=fs::read(&q).map_err(e)?;let fin=lire_fin(&o);let taille=fs::metadata(&p).map_err(e)?.len();let neuf=taille>=m.long&&empreinte(&p,m.long)?==m.id;let precedent=(m.seq.wrapping_sub(1),m.avant);
                let i=FENTE*(m.seq%2) as usize;let autre=if o.len()==2*FENTE{lire_fin(&o[FENTE-i..2*FENTE-i])}else{None};
                let mut accuser=|long:u64|{etape();o.resize(2*FENTE,0);o[i..i+FENTE].copy_from_slice(&fente(m.seq,long));let g=OpenOptions::new().write(true).open(&q).map_err(e)?;ecrire_a(&g,&o,0).and_then(|_|g.sync_all()).map_err(e)?;etape();Ok::<(),String>(())};
                match fin{
                    Some(x) if x==precedent&&taille>=m.avant=>false, // the old file, even when it begins like the new one
                    Some(x) if x==precedent&&neuf&&taille==m.long=>{accuser(m.long)?;true}
                    Some(x) if neuf&&x.0>=m.seq&&x.1>=m.long&&x.1<=taille=>true,
                    Some(x) if !neuf&&x==(m.seq,m.long)&&autre==Some(precedent)&&taille>=m.avant=>{accuser(m.avant)?;false}
                    _=>return Err(AMBIGU.into())}}};
        if !garder{oter(&s,2)?;etape();sync_dossier(d)?;}}
    if n.exists(){oter(&n,4)?;}Ok(())}
/// Tests make the program die, or a removal or a rename fail, exactly here.
fn etape(){#[cfg(test)] CHUTE.with(|c|{if c.get()>0{c.set(c.get()-1);if c.get()==0{std::process::abort();}}});}
#[cfg(test)] thread_local!{/// 1: the rename fails. 2: chain.swap cannot be removed. 4: chain.new cannot be removed.
    pub static RATES:std::cell::Cell<u32>=const{std::cell::Cell::new(0)};}
fn rate(_n:u32)->std::io::Result<()>{#[cfg(test)] if RATES.with(|x|x.get())&_n!=0{return Err(std::io::Error::other("injected"));}Ok(())}
fn oter(p:&Path,n:u32)->R<()>{etape();rate(n).and_then(|_|fs::remove_file(p)).map_err(|x|format!("{}: {x}",p.file_name().unwrap_or_default().to_string_lossy()))}
/// Which file is installed? Written and durable BEFORE the rename: acknowledgement number, length and SHA-256 of the whole new file, length of the old one
/// (always longer), checksum. Its predecessor (LAB6) only had a number and a length: it identified nothing and is refused.
struct Marque{seq:u64,long:u64,avant:u64,id:Id}
impl Marque{
    fn octets(&self)->Vec<u8>{let mut v=b"NVBSWAP2".to_vec();for x in [self.seq,self.long,self.avant]{v.extend(x.to_le_bytes());}v.extend(self.id);let h=Sha256::digest(&v);v.extend(h);v}
    fn lire(o:&[u8])->Option<Self>{let n=|i:usize|u64::from_le_bytes(o[i..i+8].try_into().unwrap());(o.len()==96&&o.starts_with(b"NVBSWAP2")&&Sha256::digest(&o[..64])[..]==o[64..]).then(||Self{seq:n(8),long:n(16),avant:n(24),id:o[32..64].try_into().unwrap()}).filter(|m|m.long<m.avant)}
}
/// Digest of the first `n` bytes: a file that has grown since keeps its identity.
fn empreinte(p:&Path,n:u64)->R<Id>{empreinte_ouverte(&File::open(p).map_err(e)?,n)}
/// Through the handle that holds the lock: Windows refuses any other.
fn empreinte_ouverte(f:&File,n:u64)->R<Id>{let mut h=Sha256::new();let mut b=vec![0;1<<20];let mut a=0;while a<n{let l=(n-a).min(b.len() as u64) as usize;lire_a(f,&mut b[..l],a).map_err(e)?;h.update(&b[..l]);a+=l as u64;}Ok(h.finalize().into())}
/// First free name for something set aside.
fn libre(d:&Path,x:&str)->PathBuf{(0u32..).map(|n|d.join(format!("{x}.removed-{n}"))).find(|b|!b.exists()).unwrap()}
const AMBIGU:&str="chain.swap does not say which chain file is installed: nothing changed; keep a copy of this directory, then use `repair`";
fn identifiants(b:&Block)->Vec<Id>{b.transactions.iter().filter_map(|t|t.intent.intent_id().ok()).collect()}

impl Chaine{
    /// Always a complete replay of every stored block, signatures included, before anything else can happen: no block is mined, no transaction
    /// admitted, no answer given on a state that this process has not verified itself.
    pub fn ouvrir(dossier:&Path,base:ConsensusState,now:u64)->R<Self>{
        let(p,q)=(dossier.join("chain.dat"),dossier.join("chain.fin"));let o=|x:&Path|OpenOptions::new().read(true).write(true).create(true).truncate(false).open(x).map_err(e);
        let _verrou=verrouiller(dossier)?;reprendre(dossier)?;let mut f=o(&p)?;exclusif(&f)?;let mut g=o(&q)?;let t=tete(&base);
        let total=f.metadata().map_err(e)?.len();let mut m=vec![];Read::by_ref(&mut g).take(2*FENTE as u64+1).read_to_end(&mut m).map_err(e)?;
        let(seq,fin)=match lire_fin(&m){Some(x)=>x,
            None if total<=TETE as u64&&!fs::read_dir(dossier).map_err(e)?.flatten().any(|x|x.file_name().to_string_lossy().starts_with("state-"))=>{f.set_len(0).map_err(e)?;f.seek(SeekFrom::Start(0)).map_err(e)?;f.write_all(&t).map_err(e)?;f.sync_all().map_err(e)?;g.set_len(0).map_err(e)?;g.seek(SeekFrom::Start(0)).map_err(e)?;g.write_all(&[0;2*FENTE]).map_err(e)?;g.seek(SeekFrom::Start(0)).map_err(e)?;g.write_all(&fente(2,TETE as u64)).map_err(e)?;g.sync_all().map_err(e)?;sync_dossier(dossier)?;(2,TETE as u64)}
            None=>return Err("chain.fin missing or damaged: nothing changed; check the disk, then use `repair`".into())};
        let total=f.metadata().map_err(e)?.len();
        if fin<TETE as u64||fin>total{return Err(format!("chain.dat shorter than acknowledged ({total} < {fin}): nothing changed; check the disk, then use `repair`"));}
        let mut lu=vec![0;TETE];f.seek(SeekFrom::Start(0)).map_err(e)?;f.read_exact(&mut lu).map_err(e)?;if lu!=t{return Err("chain file of another network or base".into());}
        let(actifs,reorganisations)=parcourir(&mut f,&base,fin).map_err(|(a,x)|format!("damaged chain at byte {a}: {x}: nothing changed; check the disk, then use `repair`"))?;
        if total>fin{f.set_len(fin).map_err(e)?;f.sync_all().map_err(e)?;} // never acknowledged
        let difficultes=difficultes(&base,&actifs,now).map_err(|x|format!("stored difficulty: {x}"))?;for x in fs::read_dir(dossier).map_err(e)?.flatten(){if x.file_name().to_string_lossy().strip_prefix("branch-").is_some_and(|n|n.ends_with(".tmp")){let _=fs::remove_file(x.path());}} // interrupted downloads
        let hauteurs=actifs.iter().enumerate().map(|(i,p)|(p.hash,base.height()+1+i as u64)).collect();
        let mut c=Self{_verrou,dossier:dossier.to_path_buf(),etat:base.clone(),base,actifs,difficultes,hauteurs,recus:VecDeque::new(),comptes:Comptes::new(),recents:VecDeque::new(),confirmees:HashMap::new(),crees:0,
            f:{let f=Disque::new(f);#[cfg(test)] porte::inscrire(&p,&f.f);f},g:Disque::new(g),fin,seq,arret:None,queue_retiree:total-fin,reorganisations,prouves:BTreeMap::new(),photo:None};
        #[cfg(test)]{c.g.panne=c.f.panne.clone();}
        for x in fs::read_dir(dossier).map_err(e)?.flatten(){if x.file_name().to_str().is_some_and(|n|n.starts_with("state-")&&n.ends_with(".snp")){let _=fs::remove_file(x.path());}} // whoever wrote them
        let bout=c.base.height()+c.actifs.len() as u64;let mut dit=std::time::Instant::now();
        for h in c.etat.height()+1..=bout{let b=lire(&c.octets(h)?).map_err(|x|format!("stored block {h}: {x}"))?;let u=c.etat.apply_block_undo(&b,now).map_err(|x|format!("stored block {h} refused by consensus: {x}"))?;c.crees+=sorties(&b);c.noter(&b);c.garder(u,sorties(&b));
            if h+2*PAS_INSTANTANE>bout{c.photographier();c.vider_photo()?;}if dit.elapsed().as_secs()>=5{dit=std::time::Instant::now();eprintln!("VERIFYING block {h} of {bout}");}}
        c.comptes=comptes(&c.etat);Ok(c)
    }
    /// Operator decision only. Keeps everything before the first damage. Nothing is destroyed: bytes, acknowledgement and mark that are replaced are first
    /// copied beside, durable. Nothing at all is written when the directory is already coherent. Interrupted anywhere, it can be asked again.
    /// The acknowledgement number never goes back: a mark that still identifies the file stays believed.
    pub fn reparer(dossier:&Path,base:&ConsensusState)->R<String>{
        let _verrou=verrouiller(dossier)?;let douteux=reprendre(dossier).is_err(); // what can be decided without the operator
        let(p,q,s,neuf)=(dossier.join("chain.dat"),dossier.join("chain.fin"),dossier.join("chain.swap"),dossier.join("chain.new"));let mut f=OpenOptions::new().read(true).write(true).open(&p).map_err(e)?;exclusif(&f)?;
        let total=f.metadata().map_err(e)?.len();let mut lu=vec![0;TETE];f.read_exact(&mut lu).map_err(e)?;if lu!=tete(base){return Err("chain file of another network or base".into());}
        let(fin,motif)=match parcourir(&mut f,base,total){Ok(_)=>(total,"no damage".to_string()),Err(x)=>x};
        let ancienne=match fs::read(&q){Ok(o)=>Some(o),Err(x) if x.kind()==std::io::ErrorKind::NotFound=>None,Err(x)=>return Err(e(x))};let accuse=ancienne.as_deref().and_then(lire_fin);
        // the mark is judged on the bytes that will be kept, not on what the acknowledgement says
        let marque=if s.exists(){Some(Marque::lire(&fs::read(&s).map_err(e)?))}else{None};let bonne=match &marque{Some(Some(m)) if fin>=m.long&&empreinte_ouverte(&f,m.long)?==m.id=>Some(m.seq),_=>None};
        // 1. copies, durable, before anything is replaced
        let mut dit=String::new();if fin<total{let a=libre(dossier,"chain");let mut o=OpenOptions::new().write(true).create_new(true).open(&a).map_err(e)?;f.seek(SeekFrom::Start(fin)).map_err(e)?;etape();std::io::copy(&mut f,&mut o).map_err(e)?;o.sync_all().map_err(e)?;}
        let juste=accuse.is_some_and(|x|x.1==fin&&bonne.is_none_or(|m|x.0>=m));
        if !juste{if let Some(o)=&ancienne{let mut c=OpenOptions::new().write(true).create_new(true).open(libre(dossier,"chain.fin")).map_err(e)?;c.write_all(o).map_err(e)?;c.sync_all().map_err(e)?;dit+="; former acknowledgement kept beside";}}
        sync_dossier(dossier)?;etape();
        // 2. a mark that does not identify the kept bytes would refuse them for ever: set aside, with the file it came with
        if marque.is_some()&&bonne.is_none(){fs::rename(&s,libre(dossier,"chain.swap")).map_err(e)?;dit+="; mark set aside";etape();}if douteux&&neuf.exists(){fs::rename(&neuf,libre(dossier,"chain.new")).map_err(e)?;etape();}sync_dossier(dossier)?;
        // 3. the file, then its acknowledgement
        if fin<total{f.set_len(fin).map_err(e)?;f.sync_all().map_err(e)?;etape();}
        if !juste{let seq=accuse.map_or(1,|x|x.0).max(bonne.unwrap_or(1)).checked_add(1).ok_or("acknowledgement number")?;let mut v=vec![0;2*FENTE];let i=FENTE*(seq%2) as usize;v[i..i+FENTE].copy_from_slice(&fente(seq,fin));
            // WIN-02: Windows only synchronises a file through a handle that may write
            let g=OpenOptions::new().write(true).create(true).truncate(false).open(&q).map_err(e)?;ecrire_a(&g,&v,0).and_then(|_|g.set_len(2*FENTE as u64)).and_then(|_|g.sync_all()).map_err(e)?;etape();}
        sync_dossier(dossier)?;Ok(format!("kept {fin} bytes, set aside {} bytes, reason: {motif}{dit}",total-fin))
    }
    #[cfg(test)] pub fn panne(&self)->Panne{self.f.panne.clone()}
    pub fn etat(&self)->&ConsensusState{&self.etat}
    pub fn blocs(&self)->usize{self.actifs.len()}
    /// Outputs created since the base, rewards included.
    pub fn crees(&self)->u64{self.crees}
    /// Set for ever by the first disk failure: the process must stop, then start again from the disk.
    pub fn arret(&self)->Option<&str>{self.arret.as_deref()}
    pub fn confirmee(&self,intent:&Id)->bool{self.confirmees.contains_key(intent)}
    /// Height of a recent transaction (last 2 016 blocks).
    #[cfg(feature="hybride01")] pub fn hauteur_transaction(&self,intent:&Id)->Option<u64>{self.confirmees.get(intent).copied()}
    fn rang(&self,h:u64)->Option<usize>{usize::try_from(h.checked_sub(self.base.height()+1)?).ok().filter(|i|*i<self.actifs.len())}
    pub fn hash(&self,h:u64)->Option<Id>{if h==self.base.height(){Some(self.base.tip())}else{self.rang(h).map(|i|self.actifs[i].hash)}}
    pub fn hauteur_de(&self,id:&Id)->Option<u64>{if *id==self.base.tip(){Some(self.base.height())}else{self.hauteurs.get(id).copied()}}
    pub fn hauteur_base(&self)->u64{self.base.height()}
    /// Start of a header check after active height `fourche`: at most PAS_DIFFICULTE known headers are read again.
    pub fn controle(&self,fourche:u64,now:u64)->R<Controle>{let avant=self.hash(fourche).ok_or("unknown fork point")?;let k=(fourche-self.base.height())as usize;let r=k/PAS_DIFFICULTE;let mut d=self.difficultes[r].clone();for i in r*PAS_DIFFICULTE..k{let p=&self.actifs[i];d.accept(self.base.height()+1+i as u64,p.temps,p.bits,now).map_err(e)?;#[cfg(test)] CONTROLES.with(|x|x.set(x.get()+1));}Ok(Controle{d,avant,h:fourche,travail:self.travail_a(k)})}
    /// Work since the base: comparable with `Controle::travail`.
    pub fn travail(&self)->Work320{self.travail_a(self.actifs.len())}
    fn travail_a(&self,k:usize)->Work320{if k==0{Work320::ZERO}else{self.actifs[k-1].travail}}
    /// Unspent coins of one owner.
    #[cfg(feature="hybride01")] pub fn pieces(&self,o:&Id)->Option<&BTreeSet<Id>>{self.comptes.get(o)}
    pub fn entetes(&self,de:u64,n:usize)->R<Vec<u8>>{let mut v=vec![];for h in de..de.saturating_add(n as u64){let Some(i)=self.rang(h) else{break};let mut b=[0;HEADER_SIZE];lire_a(&self.f.f,&mut b,self.actifs[i].debut+9).map_err(e)?;if BlockHeader::from_bytes(&b).hash()!=self.actifs[i].hash{return Err(ABIME.into());}v.extend(b);}Ok(v)}
    pub fn octets(&self,h:u64)->R<Vec<u8>>{relire(&self.f.f,&self.actifs[self.rang(h).ok_or("no such height")?])}
    fn noter(&mut self,b:&Block){self.noter_ids(identifiants(b),b.height);}
    fn noter_ids(&mut self,v:Vec<Id>,h:u64){self.confirmees.extend(v.iter().map(|i|(*i,h)));self.recents.push_back(v);if self.recents.len()>RECENTS{for i in self.recents.pop_front().unwrap(){self.confirmees.remove(&i);}}}
    fn garder(&mut self,u:BlockUndo,k:u64){self.recus.push_back((u,k));if self.recus.len()>RECUS{self.recus.pop_front();}}
    fn placer(&mut self,mut p:Place,h:u64)->R<()>{p.travail=plus(self.travail(),p.bits)?;self.hauteurs.insert(p.hash,h);self.actifs.push(p);if self.actifs.len()%PAS_DIFFICULTE==0{let k=self.actifs.len();let mut d=self.difficultes[k/PAS_DIFFICULTE-1].clone();for i in k-PAS_DIFFICULTE..k{let p=&self.actifs[i];d.accept(self.base.height()+1+i as u64,p.temps,p.bits,u64::MAX).map_err(e)?;}self.difficultes.push(d);}Ok(())}
    /// Owners of the coins a block spends, read before it is applied.
    fn depenses(&self,b:&Block)->Vec<(Id,Id)>{b.transactions.iter().flat_map(|t|&t.intent.inputs).filter_map(|i|self.etat.ledger().get(i).map(|o|(o.output.owner,*i))).collect()}
    fn inscrire(&mut self,b:&Block,o:&[u8],debut:u64,u:BlockUndo,prises:Vec<(Id,Id)>)->R<()>{self.placer(Place{genre:0,somme:somme(0,o.len() as u64,o),hash:b.hash,debut,long:o.len(),temps:b.timestamp,bits:b.bits,travail:Work320::ZERO},b.height)?;self.crees+=sorties(b);self.noter(b);self.garder(u,sorties(b));
        for(o,i) in prises{if self.comptes.get_mut(&o).is_some_and(|v|{v.remove(&i);v.is_empty()}){self.comptes.remove(&o);}}
        for(o,i) in b.transactions.iter().flat_map(|t|t.intent.outputs.iter().map(|o|o.owner).zip(t.output_ids.iter().copied())).chain(b.coinbase.iter().map(|c|(c.output.owner,c.id))){if self.etat.ledger().contains(&i){self.comptes.entry(o).or_default().insert(i);}}Ok(())}
    /// Prepares the bytes only. The state is always one that this process verified block by block.
    fn photographier(&mut self){let h=self.etat.height();if h%PAS_INSTANTANE!=0||cfg!(not(feature="hybride01")){return;}#[cfg(feature="hybride01")]{let mut v=self.crees.to_le_bytes().to_vec();v.extend(self.etat.export_snapshot());self.photo=Some(Photo{h,sommet:self.etat.tip(),octets:v,dossier:self.dossier.clone()});}}
    /// 1, under the lock. 2, `Photo::deposer`, without it. 3, `prouver`, under the lock.
    pub fn photo(&mut self)->Option<Photo>{self.photo.take()}
    pub fn prouver(&mut self,p:&Photo){self.prouves.insert(p.h,(p.sommet,Sha256::digest(&p.octets).into()));while self.prouves.len()>2{let Some((h,_))=self.prouves.pop_first() else{break;};let _=fs::remove_file(self.dossier.join(format!("state-{h}.snp")));}}
    fn vider_photo(&mut self)->R<()>{if let Some(p)=self.photo(){p.deposer()?;self.prouver(&p);}Ok(())}
    /// Record, sync, then acknowledgement, sync. An error at ANY step means: not adopted.
    fn ecrire(&mut self,genre:u8,corps:&[u8])->R<u64>{let long=corps.len() as u64;borne(genre,long)?;let mut t=vec![genre];t.extend(long.to_le_bytes());t.extend(somme(genre,long,corps));t.extend(corps);Ok(self.confirmer(&t)?+REC as u64)}
    /// Whole records, then the acknowledgement. Returns where the bytes start.
    fn confirmer(&mut self,t:&[u8])->R<u64>{let(a,seq)=(self.fin,self.seq+1);let fin=a+t.len() as u64;let r=(||{self.f.ecrire(a,t)?;self.f.sync()?;self.g.ecrire(FENTE as u64*(seq%2),&fente(seq,fin))?;self.g.sync()})();
        if let Err(x)=r{ // best effort: the new acknowledgement, if it was written, is replaced by the former length; the restart decides from what is really there
            let _=ecrire_a(&self.g.f,&fente(seq,a),FENTE as u64*(seq%2)).and_then(|_|self.g.f.sync_data());
            let m=format!("disk write failed: {x}");self.arret=Some(m.clone());return Err(m);}
        self.fin=fin;self.seq=seq;Ok(a)
    }
    /// Blocks that extend the tip, one by one: the valid prefix is kept. Memory and disk move together: if the disk refuses, the state in memory goes back.
    pub fn prolonger(&mut self,blocs:Vec<Block>,now:u64)->R<Adoption>{if let Some(x)=&self.arret{return Err(format!("stopped: {x}"));}let mut faits=vec![];
        for b in blocs{let prises=self.depenses(&b);let r=encode_block(&b).map_err(e).and_then(|o|self.etat.apply_block_undo(&b,now).map(|u|(o,u)).map_err(e));let(o,u)=match r{Ok(x)=>x,Err(x) if faits.is_empty()=>return Err(x),Err(_)=>break};
            match self.ecrire(0,&o){Ok(debut)=>self.inscrire(&b,&o,debut,u,prises)?,Err(x)=>{self.etat.undo_block(&u).expect(RECU);return Err(x);}}faits.push(b);self.photographier();}
        Ok(Adoption{suite:if faits.is_empty(){Suite::Inchangee}else{Suite::Prolongee(faits.len())},blocs:faits,annulees:vec![]})}
    /// State at the fork: a copy brought back by the undo receipts, else a snapshot proved by this process, else the base; then the blocks to replay.
    pub fn partir(&self,fourche:u64)->R<Depart>{if let Some(x)=&self.arret{return Err(format!("stopped: {x}"));}let socle=self.hash(fourche).ok_or("unknown fork point")?;let p=(self.etat.height()-fourche)as usize;let mut photo=None;
        let(etat,crees,de)=if p<=self.recus.len(){let(mut s,mut k)=(self.etat.clone(),self.crees);for(u,n) in self.recus.iter().rev().take(p){s.undo_block(u).expect(RECU);k-=n;}(s,k,fourche)}else{
            let x=self.prouves.iter().rev().find(|(h,x)|**h<=fourche&&self.hash(**h)==Some(x.0));photo=x.map(|(h,x)|(self.dossier.join(format!("state-{h}.snp")),x.1));(self.base.clone(),0,x.map_or(self.base.height(),|x|*x.0))};
        let d=|h:u64|(h-self.base.height())as usize;let reste=self.actifs[d(de)..d(fourche)].to_vec();Ok(Depart{fourche,socle,etat,crees,photo,reste,f:self.f.f.clone(),dossier:self.dossier.clone()})}
    /// Would this branch still win? The chain may have moved since its start.
    pub fn gagne(&self,n:&Branche)->R<bool>{if let Some(x)=&self.arret{return Err(format!("stopped: {x}"));}if self.hash(n.fourche)!=Some(n.socle){return Err("the fork point left the chain".into());}#[cfg(test)] ADDITIONS.with(|x|x.set(x.get()+1));let total=self.travail_a((n.fourche-self.base.height())as usize).checked_add(n.travail).ok_or("work overflow")?;Ok(!n.faits.is_empty()&&total>self.travail())}
    /// One piece of a finished branch, at most MORCEAU (or one block), goes to the chain file. The lock is held for that piece only. True: all copied.
    pub fn recopier(&mut self,n:&mut Branche)->R<bool>{let Some(i)=n.copies else{self.ecrire(4,&n.fourche.to_le_bytes())?;n.copies=Some(0);return Ok(n.faits.is_empty());};if i>=n.faits.len(){return Ok(true);}
        let a=n.faits[i].place.debut-REC as u64;let mut j=i;let mut b=a;while j<n.faits.len(){let z=n.faits[j].place.debut+n.faits[j].place.long as u64;if j>i&&z-a>MORCEAU as u64{break;}b=z;j+=1;}
        let mut o=vec![0;(b-a)as usize];lire_a(&n.f,&mut o,a).map_err(e)?;
        // S-04: every record is still the one that this process validated and wrote, before any byte reaches the chain file
        for x in &n.faits[i..j]{let p=&x.place;let d=(p.debut-REC as u64-a)as usize;let r=&o[d..d+REC+p.long];if r[0]!=2||r[1..9]!=(p.long as u64).to_le_bytes()||r[9..REC]!=p.somme||fidele(&r[REC..],p).is_err(){return Err(BRANCHE_ABIMEE.into());}}
        let debut=self.confirmer(&o)?;for x in &mut n.faits[i..j]{x.place.debut=x.place.debut-a+debut;}n.copies=Some(j);Ok(j==n.faits.len())}
    /// Blocks above the fork, to be read without the lock.
    pub fn remplaces(&self,fourche:u64)->(Vec<Place>,Arc<File>){(self.rang(fourche+1).map_or(vec![],|i|self.actifs[i..].to_vec()),self.f.f.clone())}
    /// Bytes of the file that are not active blocks.
    pub fn morts(&self)->u64{(self.fin-TETE as u64).saturating_sub(self.utiles())}
    fn utiles(&self)->u64{self.actifs.iter().map(|p|(p.long+REC)as u64).sum()}
    /// R-18, step 1, under the lock: is it time to rewrite the file? The caller holds the only place for branches: the active blocks can only be extended.
    pub fn tassement(&self)->R<Option<Tassement>>{if self.arret.is_some()||self.morts()<=MAX_MORTS.max(self.utiles()/4){return Ok(None);}let p=self.dossier.join("chain.new");let f=OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&p).map_err(e)?;let mut t=Tassement{chemin:p,f:self.f.nouveau(f),source:Some(self.f.f.clone()),base:self.base.clone(),long:TETE as u64,places:vec![],somme:Sha256::new(),fait:false,#[cfg(test)] fausse:false};let o=tete(&self.base);t.somme.update(&o);t.f.ecrire(0,&o).map_err(e)?;Ok(Some(t))}
    pub fn a_copier(&self,t:&Tassement)->Vec<Place>{self.actifs.get(t.places.len()..).unwrap_or(&[]).to_vec()}
    /// Step 3, under the lock: the last blocks, then the swap. Before the rename nothing has changed; after it, `chain.swap` finishes the work at the next start.
    /// An error before the rename leaves the node as it was. One after it stops the node, which starts again from the disk.
    pub fn remplacer(&mut self,mut t:Tassement)->R<u64>{if let Some(x)=&self.arret{return Err(format!("stopped: {x}"));}let l=self.a_copier(&t);let k=t.places.len();t.copier(&l)?;for x in &t.places[k..]{relire(&t.f.f,x)?;} // S-04: the last blocks too are read again, bodies included
        if t.places.len()!=self.actifs.len()||t.places.iter().zip(&self.actifs).any(|(a,b)|a.hash!=b.hash){return Err("the chain changed meanwhile".into());}t.f.sync().map_err(e)?;exclusif(&t.f.f)?;
        let(p,s,seq,avant)=(self.dossier.join("chain.dat"),self.dossier.join("chain.swap"),self.seq+1,self.fin);
        let marque=Marque{seq,long:t.long,avant,id:t.somme.clone().finalize().into()};
        self.f.pas()?;let r=File::create(&s).and_then(|mut f|{f.write_all(&marque.octets())?;f.sync_all()}).map_err(e).and_then(|_|sync_dossier(&self.dossier)).and_then(|_|self.f.pas());if let Err(x)=r{return Err(self.renoncer(t,&s,x));}
        t.source=None;self.f.f=t.f.f.clone(); // the old file is closed first: Windows refuses to replace an open one. `chain.lock` keeps the others out
        if let Err(x)=rate(1).and_then(|_|fs::rename(&t.chemin,&p)){let r=OpenOptions::new().read(true).write(true).open(&p).map_err(e).and_then(|f|exclusif(&f).map(|_|f));let x=format!("chain file replacement: {x}");
            match r{Ok(f) if t.chemin.exists()=>{self.f.f=Arc::new(f);#[cfg(test)] porte::inscrire(&p,&self.f.f);return Err(self.renoncer(t,&s,x));}_=>{t.fait=true;self.arret=Some(x.clone());return Err(x);}}}
        t.fait=true;let r=self.f.f.sync_all().map_err(e).and_then(|_|sync_dossier(&self.dossier)).and_then(|_|self.f.pas()).and_then(|_|self.g.ecrire(FENTE as u64*(seq%2),&fente(seq,t.long)).and_then(|_|self.g.sync()).map_err(e)).and_then(|_|self.f.pas()); // the mark stays: it is now the identity of the installed file
        if let Err(x)=r{let m=format!("chain file replacement: {x}");self.arret=Some(m.clone());return Err(m);}#[cfg(test)] porte::inscrire(&p,&self.f.f);
        self.fin=t.long;self.seq=seq;for(a,b) in self.actifs.iter_mut().zip(&t.places){(a.debut,a.genre,a.somme)=(b.debut,b.genre,b.somme);}Ok(avant-self.fin)}
    /// The old file is still installed. Its mark must go BEFORE the new file does. If it cannot, both stay and the node stops: the next start will sort it out.
    fn renoncer(&mut self,mut t:Tassement,s:&Path,x:String)->String{if let Err(y)=if s.exists(){oter(s,2).and_then(|_|sync_dossier(&self.dossier))}else{Ok(())}{t.fait=true;let m=format!("{x}; then {y}");self.arret=Some(m.clone());return m;}x}
    /// The three steps at once, before the node serves anybody.
    pub fn tasser(&mut self)->R<u64>{let Some(mut t)=self.tassement()? else{return Ok(0);};let l=self.a_copier(&t);t.copier(&l)?;t.verifier()?;self.remplacer(t)}
    /// The only place where a branch becomes the chain: one record of 85 bytes. `retour`: transactions of the last replaced blocks, not yet in the journal.
    pub fn basculer(&mut self,n:&mut Branche,retour:&mut dyn FnMut(&[SignedTransaction])->R<()>)->R<Adoption>{
        if !self.gagne(n)?{return Ok(Adoption{suite:Suite::Inchangee,blocs:vec![],annulees:vec![]});}if n.copies!=Some(n.faits.len()){return Err("branch not copied".into());}
        let k=(n.fourche-self.base.height())as usize;let p=self.etat.height()-n.fourche;
        // read without the lock while the chain was still moving: keep what is still active, add what came later
        let mut commun=0;while commun<n.relues.len()&&self.actifs.get(k+commun).is_some_and(|x|x.hash==n.relues[commun]){commun+=1;}if commun<n.relues.len(){return Err("the replaced blocks changed, try again".into());}
        let mut suite=vec![];for x in &self.actifs[k+commun..]{suite.extend(lire(&relire(&self.f.f,x)?)?.transactions);}retour(&suite)?;let mut annulees=std::mem::take(&mut n.annulees);annulees.extend(suite);
        let mut c=n.fourche.to_le_bytes().to_vec();c.extend((n.faits.len() as u32).to_le_bytes());c.extend(n.faits.last().unwrap().place.hash);self.ecrire(3,&c)?;
        for q in self.actifs.split_off(k){self.hauteurs.remove(&q.hash);}self.difficultes.truncate(k/PAS_DIFFICULTE+1);for _ in 0..p{if let Some(v)=self.recents.pop_back(){for i in v{self.confirmees.remove(&i);}}else{break;}}
        for(i,x) in std::mem::take(&mut n.faits).into_iter().enumerate(){let h=n.fourche+1+i as u64;self.placer(x.place,h)?;self.noter_ids(x.ids,h);}
        std::mem::swap(&mut self.etat,&mut n.etat);self.crees=n.crees;std::mem::swap(&mut self.recus,&mut n.recus);std::mem::swap(&mut self.comptes,&mut n.comptes); // the old state is freed by the caller, without the lock
        self.reorganisations+=1;self.photographier();Ok(Adoption{suite:Suite::Reorganisee{profondeur:p,annulees:annulees.len()},blocs:vec![],annulees})
    }
    /// After a snapshot was found altered: the next deep reorganisation starts from the base.
    pub fn oublier_photos(&mut self){self.prouves.clear();}
    #[cfg(test)] pub fn prouves(&self)->Vec<u64>{self.prouves.keys().copied().collect()}
    #[cfg(test)] pub fn deposer_photo(&mut self){self.vider_photo().unwrap();}
}
/// outputs created | state.
#[cfg(feature="hybride01")] fn lire_photo(o:&[u8])->R<(u64,&[u8])>{let(k,x)=o.split_at_checked(8).ok_or("snapshot")?;Ok((u64::from_le_bytes(k.try_into().unwrap()),x))}
fn sorties(b:&Block)->u64{b.transactions.iter().map(|t|t.output_ids.len() as u64).sum::<u64>()+b.coinbase.is_some() as u64}

/// Admitted transactions, made durable BEFORE the sender is told "admitted". A killed node loses none of them.
/// Losing or damaging this file loses no confirmed money: every line is checked again by the mempool at start.
/// The file is read line by line and rewritten when it grows, with or without blocks: at most the larger of PLAFOND and twice the pool, plus one batch.
pub struct Journal{p:PathBuf,f:Disque,fin:u64}
const PLAFOND:u64=if cfg!(test){128*1024}else{32*1024*1024};
impl Journal{
    /// Each whole line goes to `voir`. Returns the number of unreadable bytes at the end.
    pub fn ouvrir(p:&Path,mut voir:impl FnMut(Vec<u8>))->R<(Self,u64)>{let f=OpenOptions::new().read(true).write(true).create(true).truncate(false).open(p).map_err(e)?;let total=f.metadata().map_err(e)?.len();let mut r=BufReader::with_capacity(1<<20,&f);let mut i=0u64;
        while total-i>=36{let mut t=[0;36];r.read_exact(&mut t).map_err(e)?;let l=u32::from_le_bytes(t[..4].try_into().unwrap())as u64;if l>1<<20||l>total-i-36{break;}let mut c=vec![0;l as usize];r.read_exact(&mut c).map_err(e)?;if Sha256::digest(&c)[..]!=t[4..]{break;}voir(c);i+=36+l;}
        drop(r);Ok((Self{p:p.to_path_buf(),f:Disque::new(f),fin:i},total-i))}
    fn ligne(o:&[u8],b:&mut Vec<u8>){b.extend((o.len() as u32).to_le_bytes());b.extend(Sha256::digest(o));b.extend(o);}
    pub fn ajouter(&mut self,v:&[Vec<u8>])->R<()>{if v.is_empty(){return Ok(());}let mut b=vec![];for o in v{Self::ligne(o,&mut b);}self.f.ecrire(self.fin,&b).and_then(|_|self.f.sync()).map_err(|x|format!("mempool journal: {x}"))?;self.fin+=b.len() as u64;Ok(())}
    pub fn a_reduire(&self,octets_utiles:usize)->bool{self.fin>PLAFOND&&self.fin>2*octets_utiles as u64}
    #[cfg(test)] pub fn panne(&self)->Panne{self.f.panne.clone()}
    /// Atomic replacement by the present content of the pool.
    pub fn reduire<'a>(&mut self,v:impl Iterator<Item=&'a [u8]>)->R<()>{let t=self.p.with_extension("tmp");let mut f=OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&t).map_err(e)?;let(mut b,mut n)=(vec![],0u64);for o in v{Self::ligne(o,&mut b);if b.len()>1<<20{f.write_all(&b).map_err(e)?;n+=b.len() as u64;b.clear();}}f.write_all(&b).map_err(e)?;n+=b.len() as u64;f.sync_all().map_err(e)?;self.f.f=Arc::new(f); // the old file is closed first: Windows refuses to replace an open one
        fs::rename(&t,&self.p).map_err(e)?;sync_dossier(self.p.parent().ok_or("path")?)?;self.fin=n;Ok(())}
}
#[cfg(test)] pub fn enregistrement_pour_essai(genre:u8,c:&[u8])->Vec<u8>{let mut t=vec![genre];t.extend((c.len() as u64).to_le_bytes());t.extend(somme(genre,c.len() as u64,c));t.extend(c);t}
/// Verdict of the first pass on a whole journal: number of active blocks and tip.
#[cfg(test)] pub fn juger(p:&Path,o:&[u8],base:&ConsensusState)->Option<(usize,Id)>{fs::write(p,o).unwrap();let mut f=File::open(p).unwrap();if o.len()<TETE||o[..TETE]!=tete(base)[..]{return None;}parcourir(&mut f,base,o.len() as u64).ok().map(|x|(x.0.len(),x.0.last().map_or(base.tip(),|p|p.hash)))}
/// WIN-01, tests only. On Windows the lock of `chain.dat` is mandatory: even this process cannot read it through a second handle. The tests look at the
/// file through the very handle that holds the lock; the lock itself stays exactly as it is in production.
#[cfg(test)] pub mod porte{use super::*;use std::sync::{Mutex,Weak};static OUVERTS:Mutex<Vec<(PathBuf,Weak<File>)>>=Mutex::new(vec![]);
    pub fn inscrire(p:&Path,f:&Arc<File>){let mut v=OUVERTS.lock().unwrap();v.retain(|x|x.1.strong_count()>0&&x.0!=p);v.push((p.into(),Arc::downgrade(f)));}
    fn tenu(p:&Path)->Option<Arc<File>>{OUVERTS.lock().unwrap().iter().find(|x|x.0==p).and_then(|x|x.1.upgrade())}
    pub fn lire(p:&Path)->std::io::Result<Vec<u8>>{let Some(f)=tenu(p) else{return fs::read(p);};let mut v=vec![0;f.metadata()?.len() as usize];lire_a(&f,&mut v,0)?;Ok(v)}
    /// Damage done to a file that is in use.
    pub fn abimer(p:&Path,o:&[u8],a:u64)->std::io::Result<()>{match tenu(p){Some(f)=>ecrire_a(&f,o,a),None=>ecrire_a(&OpenOptions::new().write(true).open(p)?,o,a)}}
}
