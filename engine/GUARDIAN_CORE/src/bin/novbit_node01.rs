//! PHASE 1 laboratory node: durable chain, catch-up by ranges, mempool, relay, block production from the mempool.
//! Every block goes through ConsensusState::apply_block. Loopback/RFC1918 and pinned peers only. NO MAINNET.
#![forbid(unsafe_code)]
#[path="novbit_p2p_lab01/wire.rs"] #[allow(dead_code)] mod wire;
#[path="novbit_node01/chaine.rs"] mod chaine;
#[path="novbit_node01/mempool.rs"] mod mempool;
#[path="novbit_node01/reseau.rs"] mod reseau;
#[path="novbit_node01/pairs.rs"] mod pairs;
#[cfg(feature="hybride01")] #[path="novbit_node01/local.rs"] mod local;
#[cfg(test)] #[path="novbit_node01/essais.rs"] mod essais;
use std::{collections::HashMap,fs,io::Write as _,net::TcpListener,path::Path,sync::{atomic::{AtomicBool,AtomicU64,AtomicUsize,Ordering::Relaxed},Arc,Mutex},thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
use chaine::{Chaine,Journal,Suite};use ed25519_dalek::SigningKey;use mempool::{Limites,Mempool,Refus};
use novbit_bulletproofs::{block::{Block,BlockHeader},block_codec_r1c11a::{decode_block,decode_transaction},consensus::{valid_work,ConsensusState},crypto::generate_key,money::allowed_coinbase,transaction_intent::{Id,NETWORK}};
use wire::{err,Peer};
pub type R<T>=Result<T,String>;
const PLAGE_BLOCS:u32=128;/// Network sessions, of which the last ones only for peers already reached. The local door has its own places: the network can never take them.
const CONNEXIONS:usize=64;const RESERVEES:usize=16;const LOCALES:usize=16;
#[cfg(test)] pub static DECALAGE:AtomicU64=AtomicU64::new(0);
pub fn now()->u64{let t=SystemTime::now().duration_since(UNIX_EPOCH).map_or(0,|d|d.as_secs());#[cfg(test)] let t=t+DECALAGE.load(Relaxed);t}
/// Synthetic laboratory base. The timestamps of an accelerated campaign advance by 600 s and stay in the past: no rule is bypassed.
pub fn base()->R<ConsensusState>{
    #[cfg(not(feature="testnet_prive"))] let tip:[u8;32]={use sha2::Digest;sha2::Sha256::digest(b"NOVBIT-P2P-LAB01-SYNTHETIC-CHECKPOINT-NOT-HISTORICAL").into()};
    #[cfg(feature="testnet_prive")] let tip=novbit_bulletproofs::testnet_profile_domaine01::genesis(novbit_bulletproofs::testnet_profile_domaine01::INSTANCE_ACTIVE);
    ConsensusState::experimental_reference(tip,100_000).map_err(err)
}
pub struct Noeud{pub chaine:Chaine,pub pool:Mempool,pub journal:Option<Journal>,pub panne:Option<String>,
    /// R-17: transactions of the blocks that a branch is about to replace. They are neither in the pool nor, soon, in the chain: every rewriting of the
    /// journal keeps them, until the switch has given them back to the pool or the branch is abandoned.
    pub retour:Vec<Vec<u8>>}
#[derive(Default)] struct Compteurs{recues:AtomicU64,admises:AtomicU64,refusees:AtomicU64,relayees:AtomicU64,blocs_recus:AtomicU64,mines:AtomicU64,refus_blocs:AtomicU64,sessions:AtomicUsize,locales:AtomicUsize}
/// One place, taken in a single atomic step and given back whatever happens.
struct Place(Arc<Cadre>,bool);
impl Place{fn prendre(x:&Arc<Cadre>,local:bool,max:usize)->Option<Self>{(if local{&x.c.locales}else{&x.c.sessions}).try_update(Relaxed,Relaxed,|n|(n<max).then_some(n+1)).ok().map(|_|Self(x.clone(),local))}}
impl Drop for Place{fn drop(&mut self){(if self.1{&self.0.c.locales}else{&self.0.c.sessions}).fetch_sub(1,Relaxed);}}
/// Open mode: the address we announce, the book, the peers called now.
struct Ouvert{annonce:Option<Peer>,carnet:Mutex<pairs::Carnet>,actifs:Mutex<Vec<Peer>>,
    /// This outgoing peer must be replaced now.
    lacher:Mutex<Option<[u8;32]>>,isolement:Mutex<Option<&'static str>>}
/// Headers of one branch kept at once: more than nineteen years of blocks.
const MAX_SUITE:usize=1_000_000;
struct Cadre{
    /// The only place for a branch being built or installed, whoever brings it: it holds a second state and a file.
    branche:Mutex<()>,photographe:Mutex<()>,laboratoire:bool,#[cfg(feature="hybride01")] local:Option<local::Acces>,n:Mutex<Noeud>,cle:SigningKey,pairs:Vec<Peer>,ouvert:Option<Ouvert>,instance:u64,stop:AtomicBool,c:Compteurs}
const DEPASSE:&str="stale: another block came first";
impl Noeud{
    /// Opens the chain, then puts back every transaction admitted before the stop and still valid. A child may have been written before its parent:
    /// those that lack an input are offered again as long as one of them enters.
    /// The journal is only read once the whole chain has been verified again.
    pub fn ouvrir(d:&Path,lim:Limites)->R<(Self,usize,u64)>{let mut chaine=Chaine::ouvrir(d,base()?,now())?;dire(chaine.tasser());let mut pool=Mempool::new(lim);let(mut orphelines,mut poids):(Vec<Vec<u8>>,usize)=(vec![],0);
        let essai=|pool:&mut Mempool,o:&[u8]|decode_transaction(o).map_or(Err(Refus::Invalide("codec")),|t|{let c=t.intent.intent_id().is_ok_and(|i|chaine.confirmee(&i));pool.admettre(chaine.etat(),&t,c)});
        let(mut j,abime)=Journal::ouvrir(&d.join("mempool.dat"),|o|if essai(&mut pool,&o)==Err(Refus::EntreeAbsente)&&poids+o.len()<=lim.octets{poids+=o.len();orphelines.push(o);})?;
        loop{let n=orphelines.len();orphelines.retain(|o|essai(&mut pool,o)==Err(Refus::EntreeAbsente));if n==orphelines.len()||n==0{break;}}
        j.reduire(pool.toutes())?;let k=pool.len();Ok((Self{chaine,pool,journal:Some(j),panne:None,retour:vec![]},k,abime))}
    pub fn arret(&self)->Option<String>{self.panne.clone().or(self.chaine.arret().map(str::to_string))}
    /// Extension of the tip, nothing else. Everything that competes with the active chain goes through `Cadre::brancher`.
    pub fn prolonger(&mut self,fourche:u64,blocs:Vec<Block>)->R<Suite>{if let Some(x)=&self.panne{return Err(x.clone());}if self.chaine.etat().height()!=fourche{return Err(DEPASSE.into());}let a=self.chaine.prolonger(blocs,now());self.suite(a)}
    /// Last step of a branch, already validated and copied without holding the lock for long.
    pub fn basculer(&mut self,b:&mut chaine::Branche)->R<Suite>{if let Some(x)=&self.panne{return Err(x.clone());}let(j,r)=(&mut self.journal,&mut self.retour);let a=self.chaine.basculer(b,&mut |v|noter_retour(j,r,v));self.suite(a)}
    fn suite(&mut self,a:R<chaine::Adoption>)->R<Suite>{let a=match a{Ok(a)=>a,Err(x)=>{if x.starts_with("mempool journal"){self.panne=Some(x.clone());}return Err(x);}};let r=matches!(a.suite,Suite::Reorganisee{..});
        if a.suite!=Suite::Inchangee{self.pool.suivre(self.chaine.etat(),&a.blocs,a.annulees,r);}if r{self.retour.clear();}self.tasser(r);Ok(a.suite)}
    /// The journal follows the pool: rewritten after a reorganisation, and each time it has grown too much, even if no block ever comes.
    fn tasser(&mut self,force:bool){if let Some(j)=&mut self.journal{if force||j.a_reduire(self.pool.octets()+self.retour.iter().map(Vec::len).sum::<usize>()){if let Err(x)=j.reduire(self.pool.toutes().chain(self.retour.iter().map(|o|&o[..]))){self.panne=Some(format!("mempool journal: {x}"));}}}}
    /// Status per transaction: 0 admitted AND durable, 1 already known, 2 try later, 3 refused. A disk error answers nothing at all.
    pub fn recevoir(&mut self,l:&[&[u8]])->R<Vec<u8>>{let v=self.examiner(l)?;let v=v.into_iter().map(verifiee).collect();self.accueillir(v)}
    /// Steps 1 and 3 hold the lock; the signatures, step 2, are checked between them, without it.
    fn examiner(&self,l:&[&[u8]])->R<Vec<Examen>>{if let Some(x)=self.arret(){return Err(x);}let mut lot=HashMap::new();
        Ok(l.iter().map(|o|{let mut id=None;let mut s=vec![];let r=(||{let t=decode_transaction(o).map_err(|_|Refus::Invalide("codec"))?;id=t.intent.intent_id().ok();s=t.output_ids.clone();let c=id.is_some_and(|i|self.chaine.confirmee(&i));let v=self.pool.examiner(self.chaine.etat(),&t,c,&lot)?;lot.extend(v.sorties());Ok(v)})();(id,s,r)}).collect())}
    /// R-15: the answer describes the END of the batch. A transaction admitted, or already known, then pushed out by a later one of the same batch
    /// is "try later", never "admitted". What is said to be admitted is in the pool AND synced in the journal.
    fn accueillir(&mut self,l:Vec<Examen>)->R<Vec<u8>>{if let Some(x)=self.arret(){return Err(x);}let(mut v,mut suivis)=(vec![],vec![]);
        for(id,sorties,t) in l{let r=t.and_then(|t|{let c=self.chaine.confirmee(&t.id());self.pool.accueillir(self.chaine.etat(),t,c)});
            v.push(match r{Ok(i)=>{suivis.push((v.len(),i,true));0}// R-20: "already known" must be true NOW. Known when it was examined, gone since: try later
                Err(Refus::Deja)=>match id{Some(i) if self.pool.contient(&i)=>{suivis.push((v.len(),i,false));1}Some(i) if self.chaine.confirmee(&i)||sorties.iter().any(|o|self.chaine.etat().ledger().contains(o))=>1,_=>2},Err(Refus::EntreeAbsente|Refus::Immature|Refus::Pleine)=>2,Err(_)=>3});}
        let mut neuves=vec![];for(k,i,neuve) in suivis{match self.pool.brute(&i){None=>v[k]=2,Some(o) if neuve=>neuves.push(o.clone()),_=>{}}}
        if let Some(j)=&mut self.journal{if let Err(x)=j.ajouter(&neuves){self.panne=Some(x.clone());return Err(x);}}self.tasser(false);if let Some(x)=&self.panne{return Err(x.clone());}Ok(v)}
    pub fn sommet(&self,instance:u64)->Vec<u8>{let s=self.chaine.etat();let mut v=s.height().to_le_bytes().to_vec();v.extend(s.tip());v.extend(s.work().to_be_bytes());v.extend(instance.to_le_bytes());v}
    /// Recent heights one by one, then doubling steps, then the base.
    pub fn reperes(&self)->Vec<u8>{let(mut h,b)=(self.chaine.etat().height(),self.chaine.hauteur_base());let(mut v,mut pas,mut k)=(vec![],1,0);
        loop{if let Some(x)=self.chaine.hash(h){v.extend(x);}if h==b{return v;}k+=1;if k>10{pas*=2;}h=h.saturating_sub(pas).max(b);}}
    pub fn repondre(&mut self,instance:u64,op:u8,x:&[u8])->R<Vec<u8>>{if let Some(x)=self.arret(){return Err(x);}match op{
        // 1: send it to me; 0: not needed
        reseau::ANNONCE if x.len()%32==0&&x.len()<=32*reseau::MAX_ANNONCE=>Ok(x.chunks(32).map(|c|{let i:Id=c.try_into().unwrap();!(self.pool.contient(&i)||self.chaine.confirmee(&i)) as u8}).collect()),
        reseau::SOMMET if x.is_empty()=>Ok(self.sommet(instance)),
        reseau::FOURCHE if x.len()%32==0&&x.len()<=4096=>x.chunks(32).find_map(|c|self.chaine.hauteur_de(c.try_into().unwrap())).map(|h|h.to_le_bytes().to_vec()).ok_or("no common block".into()),
        reseau::ENTETES if x.len()==40=>{let de=u64::from_le_bytes(x[..8].try_into().unwrap());if de.checked_sub(1).and_then(|h|self.chaine.hash(h)).is_none_or(|h|h!=x[8..]){return Ok(vec![]);}self.chaine.entetes(de,reseau::MAX_ENTETES)}
        reseau::PLAGE if x.len()==44=>{let(de,n,avant)=(u64::from_le_bytes(x[..8].try_into().unwrap()),u32::from_le_bytes(x[8..12].try_into().unwrap()).min(PLAGE_BLOCS),&x[12..]);
            let mut v=vec![];if de.checked_sub(1).and_then(|h|self.chaine.hash(h)).is_none_or(|h|h!=avant){return Ok(v);}
            for h in de..de.saturating_add(n as u64){if h>self.chaine.etat().height(){break;}let o=self.chaine.octets(h)?;if v.len()+4+o.len()>reseau::MAX_REPONSE{break;}v.extend((o.len() as u32).to_le_bytes());v.extend(o);}Ok(v)}
        _=>Err("request".into())}}
}
/// Identifier, if the bytes can be read, and what is left to check.
type Examen=(Option<Id>,Vec<Id>,Result<mempool::AVerifier,Refus>);
fn verifiee(v:Examen)->Examen{(v.0,v.1,v.2.and_then(|t|t.signatures().map(|_|t)))}
fn dire(r:R<u64>){match r{Ok(0)=>{}Ok(n)=>eprintln!("CHAIN FILE rewritten, {n} bytes given back"),Err(e)=>eprintln!("CHAIN FILE not rewritten: {e}")}}
/// Transactions leaving the chain become durable before the chain that replaces them does.
fn noter_retour(j:&mut Option<Journal>,r:&mut Vec<Vec<u8>>,v:&[novbit_bulletproofs::transaction::SignedTransaction])->R<()>{if let Some(j)=j{let o=v.iter().filter_map(|t|novbit_bulletproofs::block_codec_r1c11a::encode_transaction(t).ok()).collect::<Vec<_>>();j.ajouter(&o)?;r.extend(o);}Ok(())}
pub fn lots(mut b:&[u8])->R<Vec<&[u8]>>{let mut v=vec![];while !b.is_empty(){let l=u32::from_le_bytes(b.get(..4).ok_or("batch")?.try_into().unwrap())as usize;v.push(b.get(4..4+l).ok_or("batch")?);b=&b[4+l..];}Ok(v)}
/// Transactions that no honest node relays: undecodable, or badly formed whatever the state of the chain.
fn fausses(b:&[u8])->usize{lots(b).map_or(1,|l|l.iter().filter(|o|decode_transaction(o).map_or(true,|t|t.intent.validate_structure().is_err()||t.intent.verify_output_ids(&t.output_ids).is_err())).count())}
fn traiter(x:&Cadre,_p:&Peer,op:u8,corps:Vec<u8>,local:bool)->R<Vec<u8>>{
    if local!=(op>=reseau::LOCALES)&&!(local&&[reseau::SOMMET,reseau::PLAGE,reseau::TX].contains(&op)){return Err("local operation".into());}
    #[cfg(feature="hybride01")] if op>=reseau::LOCALES{return match &x.local{Some(l) if l.cle==_p.key=>l.repondre(&mut x.n.lock().unwrap(),op,&corps),_=>Err("local operation".into())};}
    if op==reseau::PAIRS{let o=x.ouvert.as_ref().ok_or("closed network")?;let mut c=o.carnet.lock().unwrap();
        // the caller may announce itself, at the address it really uses only; it is shared with others once WE have reached it
        if let Some(q)=pairs::lire(&corps){let meme=q.address.ip()==_p.address.ip()||(q.address.ip().is_loopback()&&_p.address.ip().is_loopback());if q.key==_p.key&&meme{let s=q.address;c.ajouter(q,&s);}}else if !corps.is_empty(){return Err("request".into());}
        return Ok(c.partager());}
    if op==reseau::REMISE{if x.ouvert.is_none(){return Err("closed network".into());}
        // headers first here too: nothing is decoded before the range proves strictly more work than what it replaces
        let fourche=u64::from_le_bytes(corps.get(..8).ok_or("request")?.try_into().unwrap());let l=lots(&corps[8..])?;if l.is_empty()||l.len()>PLAGE_BLOCS as usize||l.iter().any(|o|o.len()<137){return Err("request".into());}
        let e:Vec<BlockHeader>=l.iter().map(|o|BlockHeader::from_bytes(o[9..137].try_into().unwrap())).collect();let(mut c,nous)={let n=x.n.lock().unwrap();(n.chaine.controle(fourche,now())?,n.chaine.travail())};c.avancer(&e,now())?;
        if c.travail>nous{let mut b=vec![];for(o,h) in l.iter().zip(&e){let k=decode_block(o).map_err(err)?;if k.hash!=h.hash(){return Err("range links".into());}b.push(k);}x.c.blocs_recus.fetch_add(b.len() as u64,Relaxed);match prendre(x,fourche,b){Err(e) if e==DEPASSE=>{}r=>{r?;}}}
        // the exact last block of this range that is now active here, or the fork point: the sender never guesses
        let n=x.n.lock().unwrap();let(h,k)=e.iter().rev().map(|k|(k.height,k.hash())).find(|k|n.chaine.hash(k.0)==Some(k.1)).or_else(||n.chaine.hash(fourche).map(|k|(fourche,k))).ok_or("the fork point left the chain")?;let mut v=h.to_le_bytes().to_vec();v.extend(k);return Ok(v);}
    if op!=reseau::TX{return x.n.lock().unwrap().repondre(x.instance,op,&corps);}
    let l=lots(&corps)?;let v=x.n.lock().unwrap().examiner(&l)?;let v=v.into_iter().map(verifiee).collect();let v=x.n.lock().unwrap().accueillir(v)?;let k=|q:u8|v.iter().filter(|y|**y==q).count() as u64;
    x.c.recues.fetch_add(l.len() as u64,Relaxed);x.c.admises.fetch_add(k(0),Relaxed);x.c.refusees.fetch_add(k(3),Relaxed);Ok(v)
}
/// Blocks whose headers already prove more work: extension under the lock, or the one common way for branches.
fn prendre(x:&Cadre,fourche:u64,b:Vec<Block>)->R<Suite>{let r={let mut n=x.n.lock().unwrap();(n.chaine.etat().height()==fourche).then(||n.prolonger(fourche,b.clone()))};if let Some(r)=r{x.photographier();return r;}x.brancher(fourche,|v|{for k in &b{v.ajouter(k,now())?;}Ok(())})}
impl Cadre{
    /// The snapshot is written without the node lock. A failure costs a slower deep reorganisation, nothing else.
    fn photographier(&self){let _un=self.photographe.lock().unwrap();let p={self.n.lock().unwrap().chaine.photo()};if let Some(p)=p{match p.deposer(){Ok(())=>self.n.lock().unwrap().chaine.prouver(&p),Err(e)=>eprintln!("SNAPSHOT {e}")}}}
    /// Every branch, from any door: one at a time, validated on its own state, copied piece by piece, then one small record. The node lock is never
    /// held for longer than one piece. Busy: `Inchangee`, the peer will be asked again.
    fn brancher(&self,fourche:u64,remplir:impl FnOnce(&mut chaine::Branche)->R<()>)->R<Suite>{let Ok(_seule)=self.branche.try_lock() else{return Ok(Suite::Inchangee);};
        let r=self.installer(fourche,remplir);self.n.lock().unwrap().retour.clear();self.tasser_chaine();r}
    /// R-18: after a branch, installed or abandoned. The copy is made without the node lock; a failure changes nothing and is tried again after the next branch.
    fn tasser_chaine(&self){dire((||{let Some(mut t)=({self.n.lock().unwrap().chaine.tassement()?}) else{return Ok(0);};loop{let l={self.n.lock().unwrap().chaine.a_copier(&t)};if l.len()<=8{break;}t.copier(&l)?;}t.verifier()?;self.n.lock().unwrap().chaine.remplacer(t)})());}
    fn installer(&self,fourche:u64,remplir:impl FnOnce(&mut chaine::Branche)->R<()>)->R<Suite>{
        let d={self.n.lock().unwrap().chaine.partir(fourche)?};let mut b=d.ouvrir(now()).inspect_err(|e|if e==chaine::ALTERE{self.n.lock().unwrap().chaine.oublier_photos();})?;remplir(&mut b)?;b.finir();
        for _ in 0..3{loop{let mut n=self.n.lock().unwrap();if !n.chaine.gagne(&b)?{return Ok(Suite::Inchangee);}if n.chaine.recopier(&mut b)?{break;}}
            let(v,f)={self.n.lock().unwrap().chaine.remplaces(fourche)};b.relire_annulees(v,&f)?;for l in b.annulees().chunks(128){let mut n=self.n.lock().unwrap();let Noeud{journal,retour,..}=&mut *n;if let Err(e)=noter_retour(journal,retour,l){n.panne=Some(e.clone());return Err(e);}}
            let r={self.n.lock().unwrap().basculer(&mut b)};match r{Err(e) if e.ends_with("try again")=>{b.oublier_annulees();self.n.lock().unwrap().retour.clear();}r=>{drop(b);self.photographier();return r;}}}Ok(Suite::Inchangee)}
}
const D:Duration=Duration::from_secs(90);const RAPPEL:Duration=Duration::from_secs(10);
/// The announced work is still greater than ours.
fn depasse(x:&Cadre,s:&[u8])->bool{s[40..80]>x.n.lock().unwrap().chaine.etat().work().to_be_bytes()[..]}
/// The peer we call has less work: hand it our blocks. Without this, the blocks of a node that nobody calls (a home miner behind a router) would stay there.
/// A fork must fit in one request; a longer one still spreads, but only through the peers that call us.
fn remettre(x:&Cadre,p:&Peer,s:&[u8])->R<()>{let h=u64::from_le_bytes(s[..8].try_into().unwrap());let(suit,rep)={let n=x.n.lock().unwrap();(n.chaine.hash(h).is_some_and(|k|k==s[8..40]),n.reperes())};
    let mut f=if suit{h}else{u64::from_le_bytes(reseau::demander(p,&x.cle,reseau::FOURCHE,&rep,D)?.try_into().map_err(|_|"fork")?)};
    while !x.stop.load(Relaxed){let mut c=f.to_le_bytes().to_vec();let mut k=0;{let n=x.n.lock().unwrap();let fin=n.chaine.etat().height();while f+k<fin&&k<PLAGE_BLOCS as u64{let o=n.chaine.octets(f+k+1)?;if k>0&&c.len()+4+o.len()>reseau::MAX_REMISE{break;}c.extend((o.len() as u32).to_le_bytes());c.extend(o);k+=1;}}
        if k==0{break;}
        // the peer may have kept only the beginning, or have moved meanwhile: go on from what it really holds
        let r=reseau::demander(p,&x.cle,reseau::REMISE,&c,D)?;if r.len()!=40{return Err("node answer".into());}let h=u64::from_le_bytes(r[..8].try_into().unwrap());if h<=f||h>f+k||x.n.lock().unwrap().chaine.hash(h).is_none_or(|z|z!=r[8..]){break;}f=h;}Ok(())}
fn synchroniser(x:&Cadre,p:&Peer,s:&[u8])->R<Suite>{
    let(rep,moi)={let n=x.n.lock().unwrap();(n.reperes(),n.chaine.etat().work().to_be_bytes())};if s[40..80]<=moi[..]{return Ok(Suite::Inchangee);}
    let r=reseau::demander(p,&x.cle,reseau::FOURCHE,&rep,D)?;let fourche=u64::from_le_bytes(r.try_into().map_err(|_|"fork")?);
    let(avant,direct,mut c)={let n=x.n.lock().unwrap();(n.chaine.hash(fourche).ok_or("fork")?,fourche==n.chaine.etat().height(),n.chaine.controle(fourche,now())?)};
    // 128 bytes per block first: the branch must prove strictly more work, under the real difficulty rule, before one body is downloaded.
    // Each header is checked once, outside the lock; only 32 bytes per block are kept.
    let mut e:Vec<Id>=vec![];loop{let mut q=(fourche+1+e.len() as u64).to_le_bytes().to_vec();q.extend(e.last().unwrap_or(&avant));let r=reseau::demander(p,&x.cle,reseau::ENTETES,&q,D)?;if r.len()%128!=0||r.len()>128*reseau::MAX_ENTETES{return Err("headers".into());}let plein=r.len()==128*reseau::MAX_ENTETES;
        let v:Vec<BlockHeader>=r.chunks(128).map(|c|BlockHeader::from_bytes(c.try_into().unwrap())).collect();c.avancer(&v,now())?;e.extend(v.iter().map(|h|h.hash()));
        if c.travail>x.n.lock().unwrap().chaine.travail(){break;}
        // another peer may have delivered the same blocks meanwhile: only work we still do not have is a false announcement
        if !plein{return if depasse(x,s){Err("announced work not proved".into())}else{Ok(Suite::Inchangee)};}
        if e.len()>MAX_SUITE||x.stop.load(Relaxed){return Err("headers".into());}}
    let mut derniere=Suite::Inchangee;
    if !direct{let mut dernier=Ok(());let r=x.brancher(fourche,|b|{dernier=telecharger(x,p,fourche,avant,&e,|k|b.ajouter(&k,now()).map(|_|true));dernier.clone()});dernier?;return r;}
    let r=telecharger(x,p,fourche,avant,&e,|k|{let(h,id)=(k.height,k.hash);let r={let mut n=x.n.lock().unwrap();if n.chaine.hash(h)==Some(id){return Ok(true);}n.prolonger(h-1,vec![k])};x.photographier();match r{Ok(s)=>{derniere=s;Ok(true)}Err(e) if e==DEPASSE=>Ok(false),Err(e)=>Err(e)}});r.map(|_|derniere)
}
/// Bodies of headers already proved, in order. `prendre` returns false when the chain has moved and there is no point in going on.
/// A peer that is far too slow frees the place: at least 32 KiB/s over the time spent, after ten minutes.
fn telecharger(x:&Cadre,p:&Peer,fourche:u64,mut avant:Id,e:&[Id],mut prendre:impl FnMut(Block)->R<bool>)->R<()>{let(t,mut octets)=(Instant::now(),0u64);let(fin,mut h)=(fourche+e.len() as u64,fourche);
    while h<fin{if x.stop.load(Relaxed){return Err("stopping".into());}if t.elapsed()>Duration::from_secs(600)&&octets/t.elapsed().as_secs()<32*1024{return Err("branch too slow".into());}
        let mut q=(h+1).to_le_bytes().to_vec();q.extend(PLAGE_BLOCS.to_le_bytes());q.extend(avant);let r=reseau::demander(p,&x.cle,reseau::PLAGE,&q,D)?;if r.is_empty(){return Err("range missing".into());}octets+=r.len() as u64;
        for o in lots(&r)?{if h==fin{break;}let k=decode_block(o).map_err(err)?;h+=1;if k.height!=h||k.previous!=avant||k.hash!=e[(h-fourche-1)as usize]{return Err("range links".into());}avant=k.hash;x.c.blocs_recus.fetch_add(1,Relaxed);if !prendre(k)?{return Ok(());}}}Ok(())}
pub fn miner(n:&mut Noeud,cle:Id)->R<usize>{
    let s=n.chaine.etat();let tx=n.pool.modele(s);let k=tx.len();let h=s.height()+1;let frais=tx.iter().map(|t|t.intent.fee).sum();
    let v=allowed_coinbase(h,frais).map_err(err)?;
    let mut b=Block::new(h,s.tip(),s.timestamp()+600,s.next_bits());b.transactions=tx;
    #[cfg(feature="hybride01")] novbit_bulletproofs::hybride01::recompense(&mut b,cle,v);
    #[cfg(not(feature="hybride01"))]{use novbit_bulletproofs::{block::Coinbase,crypto::{create_output,prove_range,random_blinding}};let m=random_blinding();
        b.coinbase=Some(Coinbase{id:[0;32],output:create_output(cle,v,&m).map_err(err)?,range_proof:prove_range(&[(v,&m)]).map_err(err)?,blinding:m.to_bytes()});}
    b.seal().map_err(err)?;
    let mut e=b.header().map_err(err)?;for i in 0..u64::MAX{e.nonce=i;if valid_work(&e.hash(),b.bits){break;}} // fixed header only: never the whole body
    b.nonce=e.nonce;b.hash=e.hash();
    match n.prolonger(h-1,vec![b])?{Suite::Prolongee(1)=>Ok(k),x=>Err(format!("own block not adopted: {x:?}"))}
}
fn cle(d:&Path)->R<SigningKey>{Ok(SigningKey::from_bytes(&fs::read(d.join("identity.key")).map_err(err)?.try_into().map_err(|_|"key size")?))}
fn etat(n:&Noeud)->String{let s=n.chaine.etat();format!("\"hauteur\":{},\"sommet\":\"{}\",\"travail\":\"{}\",\"emission\":{},\"utxo\":{},\"connus\":{},\"bits\":{},\"blocs\":{},\"reorg\":{}",s.height(),wire::hex(&s.tip()),wire::hex(&s.work().to_be_bytes()),s.issued(),s.ledger().unspent_count(),n.chaine.crees(),s.next_bits(),n.chaine.blocs(),n.chaine.reorganisations)}
fn empreinte_utxo(s:&ConsensusState)->String{use sha2::Digest;let mut v:Vec<_>=s.ledger().unspent_outputs().collect();v.sort_unstable_by_key(|o|o.id);let mut h=sha2::Sha256::new();
    for o in v{h.update(o.id);h.update(o.output.owner);h.update(o.output.value_bytes());h.update(s.coinbase_created_height(&o.id).unwrap_or(0).to_le_bytes());}
    format!("\"utxo_sha256\":\"{}\"",wire::hex(&h.finalize()))}
/// Synchronises with one peer and relays the pool to it. Pinned peer: for ever. Discovered peer: until a failure, a lie or the rotation.
fn suivre_pair(y:&Arc<Cadre>,p:&Peer,fixe:bool,duree:Duration,reussi:&mut bool){let(mut curseur,mut vu,mut rappel)=(0u64,0u64,Instant::now());let(mut echecs,mut avance,debut)=(0u32,0u32,Instant::now());
        while !y.stop.load(Relaxed)&&(fixe||(debut.elapsed()<duree&&y.ouvert.as_ref().is_none_or(|o|o.lacher.lock().unwrap().take_if(|k|*k==p.key).is_none()))){thread::sleep(if fixe{Duration::from_millis(100)}else{Duration::from_millis(300)});
            let Ok(s)=reseau::demander(p,&y.cle,reseau::SOMMET,&[],Duration::from_secs(20)) else{echecs+=1;if echecs>=3&&!fixe{return;}thread::sleep(Duration::from_millis(400));continue;};if s.len()!=88{continue;}echecs=0;if !*reussi&&!fixe{if let Some(o)=&y.ouvert{o.carnet.lock().unwrap().reussi(&p.key);}}*reussi=true;
            // The cursor always advances; every RAPPEL the whole pool is announced again. Nothing waits behind a refused transaction,
            // and a peer that restarted, was full, or lacked a parent is asked again until the transaction is confirmed.
            let i=u64::from_le_bytes(s[80..].try_into().unwrap());if i!=vu||rappel.elapsed()>RAPPEL{vu=i;curseur=0;rappel=Instant::now();}
            if let Err(e)=synchroniser(&y,p,&s){y.c.refus_blocs.fetch_add(1,Relaxed);eprintln!("SYNC_REFUSED {e}");if !fixe&&depasse(y,&s)&&!e.contains("Os {")&&!e.contains("truncated")&&!e.contains("deadline"){*reussi=false;return;}if y.stop.load(Relaxed){return;}}
            // twice in a row: the peer has usually fetched them itself by then
            if y.ouvert.is_some(){avance=if y.n.lock().unwrap().chaine.etat().work().to_be_bytes()[..]>s[40..80]{avance+1}else{0};if avance>=2{avance=0;if let Err(e)=remettre(y,p,&s){eprintln!("HAND_OVER {e}");}}}
            for _ in 0..20{let(ids,c)=y.n.lock().unwrap().pool.apres(curseur,reseau::MAX_ANNONCE);if ids.is_empty(){break;}
                let Ok(r)=reseau::demander(p,&y.cle,reseau::ANNONCE,&ids.concat(),D) else{break;};if r.len()!=ids.len(){break;}
                let voulues:Vec<Vec<u8>>={let n=y.n.lock().unwrap();ids.iter().zip(&r).filter(|x|*x.1==1).filter_map(|x|n.pool.brute(x.0).cloned()).collect()};
                let(mut k,mut ok)=(0,true);while k<voulues.len(){let mut b=vec![];while k<voulues.len()&&(b.is_empty()||b.len()+voulues[k].len()<512*1024){b.extend((voulues[k].len() as u32).to_le_bytes());b.extend(&voulues[k]);k+=1;}
                    match reseau::demander(p,&y.cle,reseau::TX,&b,D){Ok(r)=>{y.c.relayees.fetch_add(r.iter().filter(|a|**a==0).count() as u64,Relaxed);}Err(_)=>{ok=false;break;}}}
                if !ok{break;}curseur=c;}
    }}
/// Keeps up to SORTANTS outgoing peers in distinct groups, asks them for others, and warns when the node may be isolated.
/// The first ANCRES connections are never renewed; the others last between 10 and 20 minutes, at random.
fn decouvrir(y:&Arc<Cadre>){use rand::{rngs::OsRng,seq::SliceRandom,Rng};let o=y.ouvert.as_ref().unwrap();let mut fils=vec![];let(mut garde,mut seul,mut essai,mut depuis,mut dit)=(Instant::now(),Instant::now(),Instant::now(),None::<Instant>,None);let mut ancres:Vec<[u8;32]>=vec![];
    while !y.stop.load(Relaxed){let actifs=o.actifs.lock().unwrap().clone();ancres.retain(|k|actifs.iter().any(|p|p.key==*k));
        if actifs.len()<pairs::SORTANTS{let mut pris=actifs.clone();pris.extend(y.pairs.iter().filter(|p|p.address.port()>1).cloned());let q=o.carnet.lock().unwrap().choisir(&pris);if let Some(p)=q{o.actifs.lock().unwrap().push(p.clone());let duree=if ancres.len()<pairs::ANCRES{ancres.push(p.key);Duration::MAX}else{Duration::from_secs(OsRng.gen_range(600..1200))};let y=y.clone();
            fils.push(thread::spawn(move||{let o=y.ouvert.as_ref().unwrap();let mut bon=false;suivre_pair(&y,&p,false,duree,&mut bon);let mut c=o.carnet.lock().unwrap();if bon{c.reussi(&p.key);}else{c.echoue(&p.key,false);}drop(c);o.actifs.lock().unwrap().retain(|q|q.key!=p.key);}));}}
        fils.retain(|f:&thread::JoinHandle<()>|!f.is_finished());
        // one question at a time, to a random peer; answers are limited per source in the book
        let mut v=actifs.clone();v.extend(y.pairs.iter().filter(|p|p.address.port()>1).cloned());v.shuffle(&mut OsRng);
        if let Some(p)=v.first(){if let Ok(r)=reseau::demander(p,&y.cle,reseau::PAIRS,&o.annonce.as_ref().map_or(vec![],|a|pairs::ecrire(a).to_vec()),Duration::from_secs(10)){seul=Instant::now();let mut c=o.carnet.lock().unwrap();c.reussi(&p.key);if r.len()%pairs::FICHE==0&&r.len()<=pairs::FICHE*pairs::MAX_PARTAGE{for f in r.chunks(pairs::FICHE){if let Some(q)=pairs::lire(f){c.ajouter(q,&p.address);}}}}}
        // isolation: judged at each round, said when it lasts, and acted upon: new addresses are tried faster and one ordinary connection is replaced
        let retard=if y.laboratoire{0}else{let t=y.n.lock().unwrap().chaine.etat().timestamp();now().saturating_sub(t)};let motif=o.carnet.lock().unwrap().isolement(&v,seul.elapsed().as_secs(),retard);
        depuis=match(motif,depuis){(None,_)=>{*o.isolement.lock().unwrap()=None;dit=None;None}(Some(_),None)=>Some(Instant::now()),(Some(_),d)=>d};
        if let(Some(m),Some(d))=(motif,depuis){if d.elapsed()>Duration::from_secs(60)&&dit.is_none_or(|t:Instant|t.elapsed()>Duration::from_secs(60)){dit=Some(Instant::now());*o.isolement.lock().unwrap()=Some(m);eprintln!("WARNING this node may be isolated: {m}");let ordinaires:Vec<_>=actifs.iter().filter(|p|!ancres.contains(&p.key)).collect();if actifs.len()==pairs::SORTANTS{*o.lacher.lock().unwrap()=ordinaires.choose(&mut OsRng).map(|p|p.key);}}}
        if essai.elapsed()>Duration::from_secs(if motif.is_some(){5}else{60}){essai=Instant::now();let q=o.carnet.lock().unwrap().a_essayer(&actifs);if let Some(p)=q{let ok=reseau::demander(&p,&y.cle,reseau::SOMMET,&[],Duration::from_secs(5)).is_ok();let mut c=o.carnet.lock().unwrap();if ok{c.reussi(&p.key);}else{c.echoue(&p.key,false);}}}
        if garde.elapsed()>Duration::from_secs(30){garde=Instant::now();if let Err(e)=o.carnet.lock().unwrap().garder(&actifs){eprintln!("PEER_BOOK {e}");}}
        for _ in 0..10{if y.stop.load(Relaxed){break;}thread::sleep(Duration::from_millis(100));}}
    let a=o.actifs.lock().unwrap().clone();let _=o.carnet.lock().unwrap().garder(&a);for f in fils{let _=f.join();}}
/// Miner, wallet and explorer of this computer: their own places, their own key, no network quota.
fn servir_local(p:Place,mut s:std::net::TcpStream,de:std::net::SocketAddr){let x=&p.0;#[cfg(feature="hybride01")] let seul:Vec<Peer>=x.local.iter().map(|l|l.pair()).collect();#[cfg(not(feature="hybride01"))] let seul:Vec<Peer>=vec![];
    let _=s.set_nonblocking(false);if let Err(e)=reseau::servir(&mut s,de,&x.cle,&seul,false,|q,op,b|traiter(x,q,op,b,true)){eprintln!("LOCAL_REFUSED {e}");}}
fn servir_reseau(p:Place,mut s:std::net::TcpStream,de:std::net::SocketAddr){let x=&p.0;let _=s.set_nonblocking(false);let(mut poids,mut qui)=(0,None);
    let r=reseau::servir(&mut s,de,&x.cle,&x.pairs,x.ouvert.is_some(),|q,op,b|{qui=Some(q.key);if x.ouvert.as_ref().is_some_and(|o|o.carnet.lock().unwrap().exclue(&q.key)){return Err("excluded key".into());}let mauvaises=if op==reseau::TX&&x.ouvert.is_some(){fausses(&b)}else{0};if op==reseau::REMISE{poids=b.len();}if mauvaises>0{return Err("FAULT".into());}let r=traiter(x,q,op,b,false);poids+=r.as_ref().map_or(0,Vec::len);r});
    if let Some(o)=&x.ouvert{let mut c=o.carnet.lock().unwrap();c.sortir(de.ip());c.servi(de.ip(),poids);
        // only what an honest program never sends, and only once its author has signed it
        if let(Err(e),Some(k))=(&r,qui){let n=match e.as_str(){"FAULT"|"header proof of work"=>50,"request"|"request limit"|"batch"|"local operation"=>25,_=>0};if n>0&&c.faute(de.ip(),&k,n){eprintln!("KEY_EXCLUDED {} at {}",wire::hex(&k),de.ip());}}}
    if let Err(e)=r{eprintln!("SESSION_REFUSED {e}");}}
fn boucle(x:&Arc<Cadre>,ecoutes:Vec<(TcpListener,bool)>,secs:u64,mine:Option<(Id,usize,u64)>)->R<()>{
    let mut fils=vec![];
    for(l,local) in ecoutes{l.set_nonblocking(true).map_err(err)?;let y=x.clone();fils.push(thread::spawn(move||while !y.stop.load(Relaxed){match l.accept(){
        Ok((s,de)) if local=>{if !de.ip().is_loopback(){continue;}let Some(p)=Place::prendre(&y,true,LOCALES) else{continue;};thread::spawn(move||servir_local(p,s,de));}
        Ok((s,de))=>{let std::net::IpAddr::V4(a)=de.ip() else{continue;};let permis=match &y.ouvert{None=>wire::listed_source(&de,&y.pairs),Some(_)=>wire::allowed_ip(a)};if !permis{continue;}
            let reste=if y.ouvert.as_ref().is_some_and(|o|!o.carnet.lock().unwrap().connue(de.ip())){CONNEXIONS-RESERVEES}else{CONNEXIONS};let Some(p)=Place::prendre(&y,false,reste) else{continue;};if y.ouvert.as_ref().is_some_and(|o|!o.carnet.lock().unwrap().entrer(de.ip())){continue;}thread::spawn(move||servir_reseau(p,s,de));}
        Err(_)=>thread::sleep(Duration::from_millis(5))}}));}
    for p in x.pairs.clone(){if p.address.port()<2{continue;} // port 1: a client that never listens
        let y=x.clone();fils.push(thread::spawn(move||suivre_pair(&y,&p,true,Duration::MAX,&mut false)));}
    if x.ouvert.is_some(){let y=x.clone();fils.push(thread::spawn(move||decouvrir(&y)));}
    if let Some((k,min,vides))=mine{let y=x.clone();fils.push(thread::spawn(move||{let mut reste=vides;let mut dernier=Instant::now();
        while !y.stop.load(Relaxed){let mut n=y.n.lock().unwrap();let l=n.pool.len();if n.arret().is_some(){return;}
            if reste>0||l>=min||(l>0&&dernier.elapsed()>Duration::from_secs(2)){match miner(&mut n,k){Ok(_)=>{reste=reste.saturating_sub(1);y.c.mines.fetch_add(1,Relaxed);}Err(e)=>eprintln!("MINING_REFUSED {e}")}dernier=Instant::now();}
            drop(n);thread::sleep(Duration::from_millis(20));}}));}
    let t0=Instant::now();let mut tic=0;while t0.elapsed().as_secs()<secs&&!x.stop.load(Relaxed){thread::sleep(Duration::from_millis(200));tic+=1;
        if let Some(m)=x.n.lock().unwrap().arret(){x.stop.store(true,Relaxed);println!("{{\"arret_disque\":{m:?}}}");let _=std::io::stdout().flush();for f in fils{let _=f.join();}return Err(format!("DISK {m}"));}
        if tic%10==0{let n=x.n.lock().unwrap();let a=|v:&AtomicU64|v.load(Relaxed);println!("{{\"t\":{:.1},{},\"pool\":{},\"pool_octets\":{},\"recues\":{},\"admises\":{},\"refusees\":{},\"relayees\":{},\"blocs_recus\":{},\"mines\":{},\"refus_blocs\":{},\"evincees\":{},\"verifie\":1{}}}",t0.elapsed().as_secs_f64(),etat(&n),n.pool.len(),n.pool.octets(),a(&x.c.recues),a(&x.c.admises),a(&x.c.refusees),a(&x.c.relayees),a(&x.c.blocs_recus),a(&x.c.mines),a(&x.c.refus_blocs),n.pool.evincees,x.ouvert.as_ref().map_or(String::new(),|o|{let c=o.carnet.lock().unwrap();let i=o.isolement.lock().unwrap().unwrap_or("");format!(",\"sortants\":{},\"carnet\":{},\"verifies\":{},\"exclus\":{},\"isolement\":{i:?}",o.actifs.lock().unwrap().len(),c.len(),c.verifies(),c.exclus())}));let _=std::io::stdout().flush();}}
    x.stop.store(true,Relaxed);for f in fils{let _=f.join();}let n=x.n.lock().unwrap();println!("{{\"fin\":true,{},{}}}",etat(&n),empreinte_utxo(n.chaine.etat()));Ok(())
}
const USAGE:&str="novbit_node01, laboratory only, NO MAINNET\n  init <new-dir>\n  run <dir> <private-ip:port> <seconds> [local=<port>] [clock=lab] [open=yes [listen=no]] [mine=<owner> [min=<mempool transactions>] [empty=<blocks>]]\n     every stored block is verified again before the node answers, mines or admits anything\n     open=yes: finds other nodes by itself, still on private networks only\n     listen=no: outgoing calls only (home computer behind a router); its blocks are handed to the peers it calls\n     miner and wallet connect through <dir>/access.txt, on this computer only\n  report <dir>     full replay from disk, never from a snapshot, then state and digests\n  repair <dir>     operator decision: keeps the chain before the first damage, sets the rest aside";
fn run(a:&[String])->R<()>{let g=|i:usize|a.get(i).map(String::as_str).ok_or(USAGE.to_string());let d=Path::new(g(2)?);match g(1)?{
    "init"=>{fs::create_dir(d).map_err(err)?;let k=generate_key();let mut o=fs::OpenOptions::new();o.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.mode(0o600);}
        o.open(d.join("identity.key")).and_then(|mut f|f.write_all(&k.to_bytes())).map_err(err)?;fs::write(d.join("peers.txt"),"# LAB ONLY: IPv4:port public_key_hex\n").map_err(err)?;println!("PUBLIC_KEY={}",wire::hex(&k.verifying_key().to_bytes()));Ok(())}
    "report"=>{let t=Instant::now();let n=Noeud{chaine:Chaine::ouvrir(d,base()?,now())?,pool:Mempool::new(Limites::default()),journal:None,panne:None,retour:vec![]};println!("{{\"rapport\":true,\"relecture_s\":{:.1},\"queue_retiree\":{},{},{}}}",t.elapsed().as_secs_f64(),n.chaine.queue_retiree,etat(&n),empreinte_utxo(n.chaine.etat()));Ok(())}
    "repair"=>{println!("{}",Chaine::reparer(d,&base()?)?);Ok(())}
    "run"=>{let k=cle(d)?;let pairs=wire::peers(&fs::read_to_string(d.join("peers.txt")).map_err(err)?,k.verifying_key().to_bytes())?;let ad=wire::address(g(3)?,true)?;let secs=g(4)?.parse().map_err(err)?;
        let o:HashMap<&str,&str>=a[5..].iter().filter_map(|x|x.split_once('=')).collect();let mine=match o.get("mine"){Some(p)=>Some((wire::unhex32(p)?,o.get("min").unwrap_or(&"1").parse().map_err(err)?,o.get("empty").unwrap_or(&"0").parse().map_err(err)?)),None=>None};
        let t=Instant::now();let(n,reprises,abime)={let _=fs::remove_file(d.join("access.txt"));Noeud::ouvrir(d,Limites::default())}?; // no door is open yet, and the old one is no longer announced
        let n=n;
        println!("{{\"pret\":true,\"verifie\":1,\"attente_reprise\":{reprises},\"attente_abimee\":{abime},\"reseau\":\"{}\",\"relecture_s\":{:.1},\"queue_retiree\":{},{}}}",String::from_utf8_lossy(NETWORK),t.elapsed().as_secs_f64(),n.chaine.queue_retiree,etat(&n));
        let instance=u64::from_le_bytes(generate_key().to_bytes()[..8].try_into().unwrap());
        let sortant=o.get("listen")==Some(&"no");if sortant&&o.get("open")!=Some(&"yes"){return Err("listen=no needs open=yes".into());}
        let ouvert=(o.get("open")==Some(&"yes")).then(||{let moi=k.verifying_key().to_bytes();Ouvert{annonce:(!sortant).then(||Peer{address:ad,key:moi}),carnet:Mutex::new(pairs::Carnet::ouvrir(d.join("book.txt"),moi,&pairs)),actifs:Mutex::new(vec![]),lacher:Mutex::new(None),isolement:Mutex::new(None)}});
        #[allow(unused_mut)] let mut ecoutes=if sortant{vec![]}else{vec![(TcpListener::bind(ad).map_err(err)?,false)]};
        #[cfg(feature="hybride01")] let local={let l=TcpListener::bind(("127.0.0.1",o.get("local").unwrap_or(&"0").parse::<u16>().map_err(err)?)).map_err(err)?;let a=local::Acces::ouvrir(d,&k,&l,o.get("clock")==Some(&"lab"))?;ecoutes.push((l,true));Some(a)};
        let x=Arc::new(Cadre{branche:Mutex::new(()),photographe:Mutex::new(()),laboratoire:o.get("clock")==Some(&"lab"),#[cfg(feature="hybride01")] local,n:Mutex::new(n),cle:k,pairs,ouvert,instance,stop:AtomicBool::new(false),c:Compteurs::default()});
        boucle(&x,ecoutes,secs,mine)}
    _=>Err(USAGE.into())}}
fn main(){let a:Vec<String>=std::env::args().collect();if let Err(e)=run(&a){eprintln!("NODE_REFUSED: {e}");std::process::exit(if e.starts_with("DISK"){3}else{1});}}
