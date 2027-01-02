//! Dedicated trusted lab directory, one operator writer. NO wallet import.
//! The operator retains the exact expected anchor separately. This does not
//! implement F04-4, hardware anti-rollback or a production database.
use super::wire::{self,err,R,MAX_BODY};
use std::{
    fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},
    time::{SystemTime,UNIX_EPOCH},
};
use ed25519_dalek::SigningKey;
use novbit_bulletproofs::{
    block::{Block,Coinbase},block_codec_r1c11a::{encode_block,decode_block,MAX_ENCODED_BLOCK},
    consensus::{ConsensusState,valid_work},crypto::{create_output,generate_key,public_key,random_blinding},
    money::reward,
};
use novbit_core_bridge::{
    chain_block_journal_candidate::Limits,
    chain_reorg_journal_candidate::{ActivationAnchor,ForkLimits,PersistentForkChoice},
};
use sha2::{Digest,Sha256};

const MAX_BLOCKS:usize=128;
/// B-05. Profiles without ordinary transactions: 256 KiB, unchanged (a coinbase-only block is under 3 KiB).
#[cfg(not(feature="preuves_agregees"))]
const MAX_RECORD:usize=256*1024;
/// AGREG01: exactly the largest block the profile's consensus rules allow. EVERY valid block can be carried.
#[cfg(feature="preuves_agregees")]
const MAX_RECORD:usize=novbit_bulletproofs::block_codec_r1c11a::MAX_VALID_ENCODED_BLOCK;
const _:()=assert!(MAX_RECORD+8<=MAX_BODY&&MAX_RECORD<=MAX_ENCODED_BLOCK);
// The BRANCH stays narrower than consensus, on purpose: at most MAX_BLOCKS blocks and MAX_BODY bytes from
// the synthetic base, because this laboratory protocol always sends the complete branch. A longer or heavier
// valid branch is refused explicitly (`block count limit`, `bundle limit`), state untouched. A wider network
// needs ranged catch-up first (SPEC_AGREG01_2B.md, section 8).
const MAX_FILES:usize=64; // bundle directory entries including orphan pending
const LIMITS:ForkLimits=ForkLimits{root_entries:128,generations:32,
    branch:Limits{entries:260,blocks:MAX_BLOCKS as u64,bytes:8*1024*1024}};

pub fn base()->ConsensusState{
    #[cfg(not(feature="testnet_prive"))]
    let tip:[u8;32]=Sha256::digest(b"NOVBIT-P2P-LAB01-SYNTHETIC-CHECKPOINT-NOT-HISTORICAL").into();
    // LAB02 (Claude): distinct synthetic test genesis, never the historical chain.
    #[cfg(feature="testnet_prive")]
    let tip:[u8;32]=novbit_bulletproofs::testnet_profile_domaine01::genesis(novbit_bulletproofs::testnet_profile_domaine01::INSTANCE_ACTIVE);
    ConsensusState::experimental_reference(tip,100_000).unwrap()
}
fn now()->R<u64>{Ok(SystemTime::now().duration_since(UNIX_EPOCH).map_err(err)?.as_secs())}
pub fn anchor_string(a:ActivationAnchor)->String{format!("{}:{}",a.generation,wire::hex(&a.digest))}
pub fn parse_anchor(s:&str)->R<ActivationAnchor>{
    let(g,d)=s.split_once(':').ok_or("anchor GENERATION:HEX_DIGEST required")?;
    let generation=g.parse::<u64>().map_err(err)?;
    if generation>LIMITS.generations{return Err("anchor generation limit".into());}
    Ok(ActivationAnchor{generation,digest:wire::unhex32(d)?})
}
fn regular(p:&Path,max:usize)->R<Vec<u8>>{
    if !fs::symlink_metadata(p).map_err(err)?.file_type().is_file(){return Err("nonregular file".into());}
    let mut b=Vec::new();File::open(p).map_err(err)?.take(max as u64+1).read_to_end(&mut b).map_err(err)?;
    if b.len()>max{return Err("file size limit".into());}Ok(b)
}
fn dir(p:&Path)->R<()>{
    if fs::symlink_metadata(p).map_err(err)?.file_type().is_dir(){Ok(())}else{Err("non-directory".into())}
}
fn sync_dir(p:&Path)->R<()>{
    #[cfg(unix)] {File::open(p).map_err(err)?.sync_all().map_err(err)?;}
    #[cfg(windows)] {let _=p;} // Windows directory metadata durability unverified.
    Ok(())
}
fn create_file(p:&Path,bytes:&[u8])->R<()>{
    let mut o=OpenOptions::new();o.write(true).create_new(true);
    #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.mode(0o600);}
    let mut f=o.open(p).map_err(err)?;f.write_all(bytes).map_err(err)?;f.sync_all().map_err(err)
}
fn check_root(p:&Path)->R<()>{
    dir(p)?;
    if regular(&p.join("LAB_ONLY"),32)?!=wire::chain_id().to_vec(){return Err("not P2P LAB01 directory".into());}
    Ok(())
}
pub fn init(p:&Path)->R<([u8;32],ActivationAnchor)>{
    let mut d=fs::DirBuilder::new();
    #[cfg(unix)]{use std::os::unix::fs::DirBuilderExt;d.mode(0o700);}
    d.create(p).map_err(err)?; // No overwrite, no reuse of existing directory.
    fs::create_dir(p.join("journal")).map_err(err)?;fs::create_dir(p.join("bundles")).map_err(err)?;
    let k=generate_key();
    create_file(&p.join("identity.key"),&k.to_bytes())?;
    create_file(&p.join("peers.txt"),b"# LAB ONLY: IPv4:port public_key_hex\n")?;
    create_file(&p.join("LAB_ONLY"),&wire::chain_id())?;
    sync_dir(p)?;
    Ok((k.verifying_key().to_bytes(),ActivationAnchor::from_trusted_base(&base())))
}
pub fn load_key(p:&Path)->R<SigningKey>{
    check_root(p)?;
    let path=p.join("identity.key");
    #[cfg(unix)]{use std::os::unix::fs::PermissionsExt;
        if fs::symlink_metadata(&path).map_err(err)?.permissions().mode()&0o077!=0{return Err("identity permissions".into());}}
    let key:[u8;32]=regular(&path,32)?.try_into().map_err(|_|"identity key size")?;
    Ok(SigningKey::from_bytes(&key))
}
pub fn load_peers(p:&Path,k:&SigningKey)->R<Vec<wire::Peer>>{
    let text=String::from_utf8(regular(&p.join("peers.txt"),8192)?).map_err(err)?;
    wire::peers(&text,k.verifying_key().to_bytes())
}
struct Lease(PathBuf);
impl Lease{
    fn take(p:&Path)->R<Self>{
        let path=p.join("operator.lock");
        create_file(&path,format!("{}\n",std::process::id()).as_bytes())?;
        Ok(Self(path))
    }
}
impl Drop for Lease{fn drop(&mut self){let _=fs::remove_file(&self.0);}}

fn replay(blocks:&[Block],at:u64)->R<ConsensusState>{
    if blocks.len()>MAX_BLOCKS{return Err("block count limit".into());}
    let mut s=base();
    for b in blocks{
        // M19, decided by PROFILE and never by an optional feature: two nodes with the same chain ID must
        // agree on every block. AGREG01 (own NETWORK bound into every signature, B-01) validates blocks
        // containing ordinary transactions in ALL its builds; the default and DOMAINE01-A profiles refuse them.
        #[cfg(not(feature="preuves_agregees"))]
        if !b.transactions.is_empty(){return Err("ordinary transactions disabled in LAB01".into());}
        s.apply_block(b,at).map_err(err)?;
    }Ok(s)
}
fn encode(blocks:&[Block])->R<Vec<u8>>{
    if blocks.len()>MAX_BLOCKS{return Err("block count limit".into());}
    let mut out=(blocks.len() as u32).to_be_bytes().to_vec();
    for b in blocks{
        let rec=encode_block(b).map_err(err)?;
        if rec.is_empty()||rec.len()>MAX_RECORD||rec.len()>MAX_ENCODED_BLOCK{return Err("record limit".into());}
        if out.len().checked_add(4+rec.len()).ok_or("overflow")? > MAX_BODY{return Err("bundle limit".into());}
        out.extend_from_slice(&(rec.len() as u32).to_be_bytes());out.extend_from_slice(&rec);
    }Ok(out)
}
fn take<'a>(b:&mut &'a[u8],n:usize)->R<&'a[u8]>{
    if n>b.len(){return Err("truncated".into());}
    let(head,tail)=(*b).split_at(n);*b=tail;Ok(head)
}
fn u32b(b:&mut &[u8])->R<usize>{Ok(u32::from_be_bytes(take(b,4)?.try_into().unwrap())as usize)}
fn decode(mut data:&[u8])->R<Vec<Block>>{
    if data.len()>MAX_BODY{return Err("bundle limit".into());}
    let n=u32b(&mut data)?;if n>MAX_BLOCKS{return Err("block count limit".into());}
    let mut v=Vec::new();v.try_reserve_exact(n).map_err(err)?;
    for _ in 0..n{
        let len=u32b(&mut data)?;
        if len==0||len>MAX_RECORD||len>MAX_ENCODED_BLOCK{return Err("record limit".into());}
        v.push(decode_block(take(&mut data,len)?).map_err(err)?);
    }
    if !data.is_empty(){return Err("trailing bytes".into());}
    Ok(v)
}
fn bundle_name(tip:[u8;32])->String{format!("branch-{}.bin",wire::hex(&tip))}
fn save_bundle(root:&Path,tip:[u8;32],bytes:&[u8])->R<()>{
    let path=root.join(bundle_name(tip));
    match fs::symlink_metadata(&path){
        Ok(_)=>{if regular(&path,MAX_BODY)?==bytes{return Ok(());}return Err("existing bundle mismatch".into());}
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(err(e)),
    }
    let count=fs::read_dir(root).map_err(err)?.take(MAX_FILES+1).count();
    if count>=MAX_FILES-1{return Err("bundle directory limit".into());}
    let pending=root.join(format!("pending-{}.part",wire::hex(&generate_key().verifying_key().to_bytes())));
    create_file(&pending,bytes)?;fs::hard_link(&pending,&path).map_err(err)?;
    sync_dir(root)?;fs::remove_file(&pending).map_err(err)?;sync_dir(root)?;
    Ok(())
}
pub struct Store{root:PathBuf,_lease:Lease,fork:PersistentForkChoice,blocks:Vec<Block>}
impl Store{
    pub fn open(root:&Path,anchor:ActivationAnchor)->R<Self>{
        check_root(root)?;dir(&root.join("journal"))?;dir(&root.join("bundles"))?;
        let lease=Lease::take(root)?;
        let at=now()?;let b=base();
        let fork=PersistentForkChoice::open(&root.join("journal"),&b,anchor,at,LIMITS).map_err(err)?;
        // A later intact generation after an uncertain commit is NOT silently accepted.
        if fork.anchor().map_err(err)?!=anchor{return Err("operator anchor differs from journal; manual reconciliation required".into());}
        let state=fork.state().map_err(err)?;
        let blocks=if state==&b{Vec::new()}else{
            decode(&regular(&root.join("bundles").join(bundle_name(state.tip())),MAX_BODY)?)?
        };
        if &replay(&blocks,at)?!=state{return Err("stored branch differs from full consensus replay".into());}
        Ok(Self{root:root.to_path_buf(),_lease:lease,fork,blocks})
    }
    pub fn anchor(&self)->R<ActivationAnchor>{self.fork.anchor().map_err(err)}
    pub fn body(&self)->R<Vec<u8>>{self.fork.state().map_err(err)?;encode(&self.blocks)}
    pub fn status(&self)->R<String>{
        let s=self.fork.state().map_err(err)?;
        Ok(format!("HEIGHT={} TIP={} WORK={} ISSUED_ACCOUNTING={} UTXO={} ANCHOR={}",
            s.height(),wire::hex(&s.tip()),wire::hex(&s.work().to_be_bytes()),s.issued(),
            s.ledger().unspent_count(),anchor_string(self.anchor()?)))
    }
    pub fn adopt(&mut self,body:&[u8])->R<bool>{
        let blocks=decode(body)?;self.adopt_blocks(blocks)
    }
    fn adopt_blocks(&mut self,blocks:Vec<Block>)->R<bool>{
        let at=now()?;let candidate=replay(&blocks,at)?;
        if candidate.work()<=self.fork.state().map_err(err)?.work(){return Ok(false);}
        let encoded=encode(&blocks)?;
        // Publish content first; if a later commit fails, retain orphan evidence.
        save_bundle(&self.root.join("bundles"),candidate.tip(),&encoded)?;
        self.fork.consider_branch(&blocks,at).map_err(err)?;
        if self.fork.state().map_err(err)?!=&candidate{return Err("unexpected persisted state; stop".into());}
        self.blocks=blocks;Ok(true)
    }
    pub fn mine(&mut self,n:usize)->R<bool>{
        if n==0||n>16||self.blocks.len()+n>MAX_BLOCKS{return Err("mine count limit".into());}
        let mut blocks=self.blocks.clone();let mut s=self.fork.state().map_err(err)?.clone();
        let at=now()?;
        for _ in 0..n{
            let owner=generate_key();let blind=random_blinding();
            // The laboratory has no real wallet and discards the synthetic owner private key.
            let mut b=Block::new(s.height().checked_add(1).ok_or("height")?,s.tip(),
                s.timestamp().checked_add(600).ok_or("timestamp")?,s.next_bits());
            b.coinbase=Some(Coinbase{id:[0;32],output:create_output(public_key(&owner),reward(b.height),&blind).map_err(err)?,range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(b.height), &blind)]).map_err(err)?, blinding:blind.to_bytes()});
            b.seal().map_err(err)?;
            let mut found=false;
            for n in 0..1_000_000u64{b.nonce=n;b.hash=b.calculate_hash().map_err(err)?;
                if valid_work(&b.hash,b.bits){found=true;break;}}
            if !found{return Err("mining budget exhausted".into());}
            s.apply_block(&b,at).map_err(err)?;blocks.push(b);
        }
        self.adopt_blocks(blocks)
    }
}
/// Laboratory producers, feature `demo_tx` only. They cannot change what the node accepts.
#[cfg(feature="demo_tx")]
impl Store{
    pub fn mine_demo(&mut self,limits:bool)->R<bool>{
        let mut f=super::demo::Factory::new(&self.blocks,self.fork.state().map_err(err)?,now()?);
        if limits{f.limits()?}else{f.partial_spend()?}
        self.adopt_blocks(f.blocks)
    }
}
/// Read-only reports of the validated state, for exact comparison between nodes.
#[cfg(feature="preuves_agregees")]
impl Store{
    pub fn transactions(&self)->usize{self.blocks.iter().map(|b|b.transactions.len()).sum()}
    pub fn utxo_list(&self)->R<String>{
        let s=self.fork.state().map_err(err)?;
        let mut known:Vec<_>=s.ledger().known_output_ids().copied().collect();known.sort_unstable();
        let mut all:Vec<_>=s.ledger().unspent_outputs().collect();all.sort_unstable_by_key(|o|o.id);
        let mut out=format!("TIP={} KNOWN={} KNOWN_SHA256={} UNSPENT={}\n",wire::hex(&s.tip()),known.len(),
            wire::hex(&Sha256::digest(known.concat())),all.len());
        for o in all{
            let h=s.coinbase_created_height(&o.id).map_or("-".to_string(),|h|h.to_string());
            out+=&format!("{} {} {} {h}\n",wire::hex(&o.id),wire::hex(&o.output.owner),wire::hex(&o.output.commitment));
        }
        Ok(out)
    }
}
/// CLAUDE P2P-3: after an uncertain commit the operator could not learn which
/// generation the journal holds. This read-only report fully replays the stored
/// branch from the synthetic base; it ACCEPTS NOTHING: every other command still
/// requires the operator's independently retained exact anchor.
pub fn inspect(root:&Path)->R<String>{
    let mut s=Store::open_trusting_journal(root)?;
    let a=s.anchor()?;let st=s.status()?;s.blocks.clear();
    Ok(format!("JOURNAL_ANCHOR_NOT_ACCEPTED={} {}\nCompare with the anchor retained outside the directory before any use.",anchor_string(a),st))
}
impl Store{
    fn open_trusting_journal(root:&Path)->R<Self>{
        check_root(root)?;dir(&root.join("journal"))?;dir(&root.join("bundles"))?;
        let lease=Lease::take(root)?;
        let at=now()?;let b=base();
        let fork=PersistentForkChoice::open(&root.join("journal"),&b,ActivationAnchor::from_trusted_base(&b),at,LIMITS).map_err(err)?;
        let state=fork.state().map_err(err)?;
        let blocks=if state==&b{Vec::new()}else{
            decode(&regular(&root.join("bundles").join(bundle_name(state.tip())),MAX_BODY)?)?
        };
        if &replay(&blocks,at)?!=state{return Err("stored branch differs from full consensus replay".into());}
        Ok(Self{root:root.to_path_buf(),_lease:lease,fork,blocks})
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use super::super::demo::Factory;
    use std::net::TcpListener;
    struct Dir(PathBuf);
    impl Dir{fn new(n:&str)->Self{let p=std::env::temp_dir().join(format!("novbit-store-{n}-{}",std::process::id()));
        let _=fs::remove_dir_all(&p);Self(p)}}
    impl Drop for Dir{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}

    /// M19 through the real path (authenticated TCP exchange, then `adopt`), in the three profiles:
    /// a correctly signed ordinary payment of the SAME profile, valid for this very consensus.
    #[test]
    fn m19_rule_depends_on_the_profile_only(){
        let mut f=Factory::new(&[],&base(),now().unwrap());f.partial_spend().unwrap();
        let(blocks,expected)=(f.blocks,f.state);
        assert_eq!(blocks.iter().map(|b|b.transactions.len()).sum::<usize>(),2);
        let body=encode(&blocks).unwrap();
        // Witness: the consensus core of this profile accepts the whole branch.
        let mut s=base();for b in decode(&body).unwrap(){s.apply_block(&b,now().unwrap()).unwrap();}
        assert_eq!(s,expected);
        let(server,client)=(generate_key(),generate_key());
        let l=TcpListener::bind("127.0.0.1:0").unwrap();let at=match l.local_addr().unwrap(){std::net::SocketAddr::V4(a)=>a,_=>unreachable!()};
        let allow=vec![wire::Peer{address:"127.0.0.1:1".parse().unwrap(),key:client.verifying_key().to_bytes()}];
        let(k,sent)=(server.clone(),body.clone());
        let t=std::thread::spawn(move||{let(mut c,r)=l.accept().unwrap();wire::serve_one(&mut c,r,&k,&allow,&sent).unwrap();});
        let got=wire::fetch(&wire::Peer{address:at,key:server.verifying_key().to_bytes()},&client).unwrap();t.join().unwrap();
        assert_eq!(got,body);
        let d=Dir::new("m19");let(_,anchor)=init(&d.0).unwrap();
        let mut node=Store::open(&d.0,anchor).unwrap();let before=node.status().unwrap();
        if cfg!(feature="preuves_agregees"){
            assert_eq!(node.adopt(&got),Ok(true));assert_eq!(node.fork.state().unwrap(),&expected);
            let a=node.anchor().unwrap();drop(node);
            assert_eq!(Store::open(&d.0,a).unwrap().fork.state().unwrap(),&expected);
        }else{
            assert_eq!(node.adopt(&got),Err("ordinary transactions disabled in LAB01".to_string()));
            assert_eq!(node.status().unwrap(),before);assert_eq!(node.fork.state().unwrap(),&base());
            // Positive control: the same branch without its two transaction blocks is adopted.
            assert_eq!(node.adopt(&encode(&blocks[..100]).unwrap()),Ok(true));
        }
    }
    #[test]
    fn transport_limits_are_exact_and_explicit(){
        let mut f=Factory::new(&[],&base(),now().unwrap());f.push(&generate_key(),Vec::new(),0).unwrap();
        let rec=encode_block(&f.blocks[0]).unwrap();
        let body=|len:usize|{let mut b=1u32.to_be_bytes().to_vec();b.extend((len as u32).to_be_bytes());
            let mut r=rec.clone();r.resize(len,0);b.extend(r);b};
        // Literal values: 256 KiB (unchanged) or the largest valid AGREG01 block.
        assert_eq!(MAX_RECORD,if cfg!(feature="preuves_agregees"){667_468}else{262_144});assert_eq!(MAX_BODY,4_194_304);
        // At the limit the record is read (and refused as malformed); one byte more is refused on its length alone.
        assert_eq!(decode(&body(MAX_RECORD)).unwrap_err(),"Trailing");
        assert_eq!(decode(&body(MAX_RECORD+1)).unwrap_err(),"record limit");
        let mut lie=body(rec.len());lie[4..8].copy_from_slice(&((MAX_RECORD+1) as u32).to_be_bytes());
        assert_eq!(decode(&lie).unwrap_err(),"record limit");
        let many=vec![f.blocks[0].clone();MAX_BLOCKS+1];
        assert_eq!(encode(&many).unwrap_err(),"block count limit");
        assert_eq!(decode(&vec![0;MAX_BODY+1]).unwrap_err(),"bundle limit");
    }
}
