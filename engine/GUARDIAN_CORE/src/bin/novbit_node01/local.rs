//! What the miner and the wallet may ask, on this computer only. Access: a key file written in the node directory.
//! The node never receives a private key, a seed or a password. It builds the block; the miner only searches the nonce.
use std::{collections::VecDeque,fs,io::Write as _,net::TcpListener,path::Path,sync::Mutex};
use ed25519_dalek::SigningKey;
use novbit_bulletproofs::{block::Block,consensus::valid_work,crypto::generate_key,hybride01::recompense,money::allowed_coinbase,transaction_intent::Id};
use super::{chaine::Suite,now,reseau,wire::{self,err,Peer},Noeud,R};
const MODELES:usize=64;const PAGE:usize=if cfg!(test){50}else{5_000};
pub struct Acces{pub cle:[u8;32],port:u16,lab:bool,modeles:Mutex<(u64,VecDeque<(u64,Block)>)>}
impl Acces{
    pub fn ouvrir(d:&Path,noeud:&SigningKey,l:&TcpListener,lab:bool)->R<Self>{let p=d.join("local.key");
        if !p.exists(){let mut o=fs::OpenOptions::new();o.write(true).create_new(true);#[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.mode(0o600);}o.open(&p).and_then(|mut f|f.write_all(&generate_key().to_bytes())).map_err(err)?;}
        let k=SigningKey::from_bytes(&fs::read(&p).map_err(err)?.try_into().map_err(|_|"local key size")?);let port=l.local_addr().map_err(err)?.port();
        fs::write(d.join("access.txt"),format!("127.0.0.1:{port} {}\n",wire::hex(&noeud.verifying_key().to_bytes()))).map_err(err)?;Ok(Self{cle:k.verifying_key().to_bytes(),port,lab,modeles:Mutex::new((0,VecDeque::new()))})}
    /// The only caller admitted on the local door. This key is refused on the network door.
    pub fn pair(&self)->Peer{let _=self.port;Peer{address:"127.0.0.1:1".parse().unwrap(),key:self.cle}}
    pub fn repondre(&self,n:&mut Noeud,op:u8,x:&[u8])->R<Vec<u8>>{if let Some(m)=n.arret(){return Err(m);}match op{
        // owner (32) -> template id (8) | header (128)
        reseau::MODELE if x.len()==32=>{let cle:Id=x.try_into().unwrap();if cle==[0;32]{return Err("null owner".into());}let b=construire(n,cle,self.lab)?;let h=b.header().map_err(err)?.to_bytes();let mut m=self.modeles.lock().unwrap();m.0+=1;let i=m.0;m.1.push_back((i,b));if m.1.len()>MODELES{m.1.pop_front();}let mut v=i.to_le_bytes().to_vec();v.extend(h);Ok(v)}
        // template id (8) | nonce (8) -> height (8) | hash (32)
        reseau::SOUMETTRE if x.len()==16=>{let(i,nonce)=(u64::from_le_bytes(x[..8].try_into().unwrap()),u64::from_le_bytes(x[8..].try_into().unwrap()));let mut b=self.modeles.lock().unwrap().1.iter().find(|m|m.0==i).ok_or("unknown or old template")?.1.clone();
            let mut h=b.header().map_err(err)?;h.nonce=nonce;let id=h.hash();if !valid_work(&id,h.bits){return Err("insufficient proof of work".into());}b.nonce=nonce;b.hash=id;let ha=b.height;
            match n.prolonger(ha-1,vec![b])?{Suite::Prolongee(1)=>{let mut v=ha.to_le_bytes().to_vec();v.extend(id);Ok(v)}_=>Err("stale block: another one came first".into())}}
        // W-05. first owner (4) | after this coin (32) | owners (32 each) -> height (8) | tip (32) | more (1) | owner to go on with (4) | coin (32) |
        //   for each coin: id (32) | owner (32) | amount (8) | first spendable height (8), 0 if not yet mined.
        // The tip lets the wallet refuse a mixture of two states. Cost: the coins of these owners, not the whole state.
        reseau::PIECES if x.len()>=36&&(x.len()-36)%32==0&&x.len()<=4096=>{let debut=u32::from_le_bytes(x[..4].try_into().unwrap())as usize;let q:Vec<Id>=x[36..].chunks(32).map(|c|c.try_into().unwrap()).collect();let mut apres:Id=x[4..36].try_into().unwrap();let s=n.chaine.etat();let mut v=s.height().to_le_bytes().to_vec();v.extend(s.tip());v.extend([0;37]);let mut k=0;
            for(r,o) in q.iter().enumerate().skip(debut){if let Some(p)=n.chaine.pieces(o){for i in p.range((std::ops::Bound::Excluded(apres),std::ops::Bound::Unbounded)){if k==PAGE{v[40]=1;v[41..45].copy_from_slice(&(r as u32).to_le_bytes());v[45..77].copy_from_slice(&apres);return Ok(v);}apres=*i;if n.pool.depensee(i){continue;}let Some(c)=s.ledger().get(i) else{return Err("coin index".into());};k+=1;
                v.extend(i);v.extend(o);v.extend(c.output.amount.to_le_bytes());v.extend(s.coinbase_created_height(i).map_or(1,|h|h+novbit_bulletproofs::money::COINBASE_MATURITY).to_le_bytes());}}apres=[0;32];}
            let q:std::collections::HashSet<Id>=q.into_iter().collect();for(i,o) in n.pool.en_attente().filter(|x|q.contains(&x.1.owner)&&!n.pool.depensee(x.0)).take(PAGE){v.extend(i);v.extend(o.owner);v.extend(o.amount.to_le_bytes());v.extend([0;8]);}Ok(v)}
        // W-03. encoded transaction -> its height (8), 0 unknown, 1 waiting | height of the chain (8) | tip (32) | per input: 1 can be spent in the next block,
        // 2 created by a waiting transaction, 3 reward still immature, 4 already used by another waiting transaction, 0 nowhere
        reseau::EXAMEN=>{let t=novbit_bulletproofs::block_codec_r1c11a::decode_transaction(x).map_err(err)?;let i=t.intent.intent_id()?;let mut v=n.chaine.hauteur_transaction(&i).unwrap_or(n.pool.contient(&i)as u64).to_le_bytes().to_vec();v.extend(n.chaine.etat().height().to_le_bytes());v.extend(n.chaine.etat().tip());v.extend(t.intent.inputs.iter().map(|k|{let s=n.chaine.etat();let la=s.ledger().contains(k);if !la&&!n.pool.cree(k){0}else if n.pool.prise_par(k).is_some_and(|x|*x!=i){4}else if !la{2}else if s.coinbase_created_height(k).is_some_and(|h|h+novbit_bulletproofs::money::COINBASE_MATURITY>s.height()+1){3}else{1}}));Ok(v)}
        // transaction ids -> height, 0 unknown, 1 waiting
        reseau::STATUT if x.len()%32==0&&x.len()<=4096=>Ok(x.chunks(32).flat_map(|c|{let i:Id=c.try_into().unwrap();n.chaine.hauteur_transaction(&i).unwrap_or(n.pool.contient(&i)as u64).to_le_bytes()}).collect()),
        _=>Err("request".into())}}
}
/// Block for `cle`, everything ready except the nonce. Laboratory clock: 600 s after the parent; else this computer's clock.
fn construire(n:&Noeud,cle:Id,lab:bool)->R<Block>{
    let s=n.chaine.etat();let tx=n.pool.modele(s);let h=s.height()+1;let frais=tx.iter().map(|t|t.intent.fee).sum();let t=if lab{s.timestamp()+600}else{now().max(s.timestamp()+1)};
    let mut b=Block::new(h,s.tip(),t,s.next_bits());b.transactions=tx;recompense(&mut b,cle,allowed_coinbase(h,frais).map_err(err)?);b.seal().map_err(err)?;Ok(b)
}
