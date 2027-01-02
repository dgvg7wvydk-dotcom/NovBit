//! Private multi-process loopback lab. This is an integration-test executable,
//! not a P2P service or a public testnet. All balances and keys are synthetic.
#![cfg(any(unix, windows))]
use std::{
    fs, io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, Shutdown},
    path::{Path, PathBuf}, process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use novbit_bulletproofs::{
    block::{Block, Coinbase}, block_codec_r1c11a::{encode_block, decode_block, MAX_ENCODED_BLOCK},
    consensus::{ConsensusState, valid_work}, crypto::{create_output,generate_key,public_key,random_blinding},
    money::reward,
};
use novbit_core_bridge::{
    chain_block_journal_candidate::Limits,
    chain_reorg_journal_candidate::{ActivationAnchor, ForkLimits, PersistentForkChoice},
};
use sha2::{Digest,Sha256};

type LabResult<T> = Result<T,String>;
const MAGIC: &[u8;8] = b"NVBTEST1";
const LAB: &[u8] = b"NOVBIT-PRIVATE-LOOPBACK-LAB-01";
const MAX_FRAME: usize = 4*1024*1024;
const MAX_RECORD: usize = 256*1024;
const MAX_BLOCKS: usize = 64;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(240);
const NOW: u64 = 1_000_000;
const LIMITS: ForkLimits = ForkLimits { root_entries:128, generations:32,
    branch:Limits { entries:130, blocks:MAX_BLOCKS as u64, bytes:8*1024*1024 } };
const GET:u8=1;
const SYNC:u8=2;
const STATUS:u8=3;
const STOP:u8=4;
const OK:u8=0x80;
const REJECT:u8=0x81;
const SENTINEL:&[u8]=b"NOVBIT-LAB-01-SYNTHETIC-ONLY";
const CHILD:&str="private_node_child";
static SERIAL:AtomicU64=AtomicU64::new(0);

fn err<E:std::fmt::Debug>(e:E)->String { format!("{e:?}") }
fn chain_id()->[u8;32] { Sha256::digest(LAB).into() }
fn base()->ConsensusState {
    // Separate synthetic checkpoint, NO import of the historical UTXO.
    let tip:[u8;32]=Sha256::digest(b"NOVBIT-LAB01-SYNTHETIC-CHECKPOINT").into();
    ConsensusState::experimental_reference(tip,100_000).unwrap()
}
fn replay_from(b:&ConsensusState, blocks:&[Block])->LabResult<ConsensusState>{
    let mut s=b.clone();
    for x in blocks { s.apply_block(x,NOW).map_err(err)?; }
    Ok(s)
}
fn replay(blocks:&[Block])->LabResult<ConsensusState>{ replay_from(&base(),blocks) }
fn mine_chain(b:&ConsensusState,count:usize,step:u64)->(Vec<Block>,ConsensusState){
    let mut s=b.clone();
    let mut blocks=Vec::new();
    for _ in 0..count {
        let key=generate_key(); let blind=random_blinding();
        let mut x=Block::new(s.height()+1,s.tip(),s.timestamp()+step,s.next_bits());
        x.coinbase=Some(Coinbase{id:[0;32],output:create_output(public_key(&key),reward(x.height),&blind).unwrap(),range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(x.height), &blind)]).unwrap(), blinding:blind.to_bytes()});
        x.seal().unwrap();
        let mut found=false;
        for nonce in 0..1_000_000 {
            x.nonce=nonce;x.hash=x.calculate_hash().unwrap();
            if valid_work(&x.hash,x.bits){found=true;break;}
        }
        assert!(found,"bounded mining");
        s.apply_block(&x,NOW).unwrap();blocks.push(x);
    }
    (blocks,s)
}

fn remaining(until:Instant)->LabResult<Duration>{
    let d=until.checked_duration_since(Instant::now()).ok_or("deadline")?;
    if d.is_zero(){Err("deadline".into())}else{Ok(d)}
}
fn read_exact_deadline(s:&mut TcpStream,mut dst:&mut [u8],until:Instant)->LabResult<()>{
    while !dst.is_empty() {
        s.set_read_timeout(Some(remaining(until)?)).map_err(err)?;
        match s.read(dst) {
            Ok(0)=>return Err("truncated frame".into()),
            Ok(n)=>{let (_,tail)=dst.split_at_mut(n);dst=tail;}
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(err(e)),
        }
    }
    Ok(())
}
fn write_deadline(s:&mut TcpStream,mut src:&[u8],until:Instant)->LabResult<()>{
    while !src.is_empty() {
        s.set_write_timeout(Some(remaining(until)?)).map_err(err)?;
        match s.write(src) {
            Ok(0)=>return Err("short write".into()),
            Ok(n)=>src=&src[n..],
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(err(e)),
        }
    }
    Ok(())
}
fn header(cmd:u8,len:u32)->[u8;45]{
    let mut h=[0;45]; h[..8].copy_from_slice(MAGIC);h[8..40].copy_from_slice(&chain_id());
    h[40]=cmd;h[41..45].copy_from_slice(&len.to_be_bytes());h
}
fn send(s:&mut TcpStream,cmd:u8,body:&[u8],time:Duration)->LabResult<()>{
    if body.len()>MAX_FRAME {return Err("frame size".into());}
    let until=Instant::now()+time;
    write_deadline(s,&header(cmd,body.len() as u32),until)?;
    write_deadline(s,body,until)?;
    s.shutdown(Shutdown::Write).map_err(err)
}
fn receive(s:&mut TcpStream,time:Duration)->LabResult<(u8,Vec<u8>)>{
    let until=Instant::now()+time;
    let mut h=[0;45];read_exact_deadline(s,&mut h,until)?;
    if &h[..8]!=MAGIC || &h[8..40]!=chain_id().as_slice(){return Err("wrong wire identity".into());}
    let n=u32::from_be_bytes(h[41..45].try_into().unwrap()) as usize;
    if n>MAX_FRAME{return Err("frame limit".into());}
    let mut body=Vec::new();body.try_reserve_exact(n).map_err(err)?;body.resize(n,0);
    read_exact_deadline(s,&mut body,until)?;
    let mut extra=[0;1];
    loop {
        s.set_read_timeout(Some(remaining(until)?)).map_err(err)?;
        match s.read(&mut extra) {
            Ok(0)=>break,
            Ok(_)=>return Err("trailing frame bytes".into()),
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(e)=>return Err(err(e)),
        }
    }
    Ok((h[40],body))
}
fn connect(port:u16)->LabResult<TcpStream>{
    if port==0{return Err("zero port".into());}
    let addr=SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST,port));
    TcpStream::connect_timeout(&addr,NETWORK_TIMEOUT).map_err(err)
}
fn call(port:u16,cmd:u8,payload:&[u8],time:Duration)->LabResult<Vec<u8>>{
    let mut s=connect(port)?;
    send(&mut s,cmd,payload,NETWORK_TIMEOUT)?;
    let (kind,body)=receive(&mut s,time)?;
    if kind!=OK{return Err("peer rejected request".into());}
    Ok(body)
}
fn encode_branch(blocks:&[Block])->LabResult<Vec<u8>>{
    if blocks.len()>MAX_BLOCKS{return Err("block count limit".into());}
    let mut out=(blocks.len() as u32).to_be_bytes().to_vec();
    for b in blocks {
        let bytes=encode_block(b).map_err(err)?;
        if bytes.is_empty() || bytes.len()>MAX_RECORD || bytes.len()>MAX_ENCODED_BLOCK {
            return Err("record limit".into());
        }
        let size=out.len().checked_add(4).and_then(|n|n.checked_add(bytes.len())).ok_or("size")?;
        if size>MAX_FRAME{return Err("branch byte limit".into());}
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());out.extend_from_slice(&bytes);
    }
    Ok(out)
}
fn take<'a>(src:&mut &'a [u8],n:usize)->LabResult<&'a [u8]>{
    if n>src.len(){return Err("truncated branch".into());}
    let (head,tail)=(*src).split_at(n);*src=tail;Ok(head)
}
fn count(src:&mut &[u8])->LabResult<usize>{Ok(u32::from_be_bytes(take(src,4)?.try_into().unwrap()) as usize)}
fn decode_branch(mut bytes:&[u8])->LabResult<Vec<Block>>{
    if bytes.len()>MAX_FRAME{return Err("branch byte limit".into());}
    let n=count(&mut bytes)?;
    if n>MAX_BLOCKS{return Err("block count limit".into());}
    let mut blocks=Vec::new();blocks.try_reserve_exact(n).map_err(err)?;
    for _ in 0..n {
        let len=count(&mut bytes)?;
        if len==0 || len>MAX_RECORD || len>MAX_ENCODED_BLOCK{return Err("record limit".into());}
        blocks.push(decode_block(take(&mut bytes,len)?).map_err(err)?);
    }
    if !bytes.is_empty(){return Err("trailing branch bytes".into());}
    Ok(blocks)
}
fn fetch(port:u16)->LabResult<Vec<Block>>{
    let bytes=call(port,GET,&[],NETWORK_TIMEOUT)?;
    decode_branch(&bytes)
}
fn anchor_bytes(a:ActivationAnchor)->Vec<u8>{
    let mut v=a.generation.to_be_bytes().to_vec();v.extend_from_slice(&a.digest);v
}
fn read_anchor(b:&[u8])->LabResult<ActivationAnchor>{
    if b.len()!=40{return Err("anchor size".into());}
    Ok(ActivationAnchor{generation:u64::from_be_bytes(b[..8].try_into().unwrap()),digest:b[8..].try_into().unwrap()})
}
#[derive(Debug,Clone,PartialEq,Eq)]
struct Summary {height:u64,tip:[u8;32],work:[u8;40],issued:u64,anchor:ActivationAnchor,unspent:u64,known:u64}
impl Summary {
    fn from_state(s:&ConsensusState,a:ActivationAnchor)->Self{
        Self{height:s.height(),tip:s.tip(),work:s.work().to_be_bytes(),issued:s.issued(),anchor:a,
            unspent:s.ledger().unspent_count() as u64,known:s.ledger().known_count() as u64}
    }
    fn bytes(&self)->Vec<u8>{
        let mut v=self.height.to_be_bytes().to_vec();v.extend_from_slice(&self.tip);
        v.extend_from_slice(&self.work);v.extend_from_slice(&self.issued.to_be_bytes());
        v.extend_from_slice(&anchor_bytes(self.anchor));v.extend_from_slice(&self.unspent.to_be_bytes());
        v.extend_from_slice(&self.known.to_be_bytes());v
    }
    fn parse(v:&[u8])->LabResult<Self>{
        if v.len()!=144{return Err("status size".into());}
        let num=|s:&[u8]|u64::from_be_bytes(s.try_into().unwrap());
        Ok(Self{height:num(&v[..8]),tip:v[8..40].try_into().unwrap(),work:v[40..80].try_into().unwrap(),
            issued:num(&v[80..88]),anchor:read_anchor(&v[88..128])?,
            unspent:num(&v[128..136]),known:num(&v[136..144])})
    }
}
struct Node {fork:PersistentForkChoice,blocks:Vec<Block>,invalid:bool}
impl Node {
    fn start(dir:&Path)->LabResult<Self>{
        let seed=read_bounded(&dir.join("seed.bin"),MAX_FRAME)?;
        let blocks=decode_branch(&seed)?;
        let exact=replay(&blocks)?;
        let a=read_anchor(&read_bounded(&dir.join("anchor.bin"),40)?)?;
        let b=base();
        let mut f=PersistentForkChoice::open(&dir.join("journal"),&b,a,NOW,LIMITS).map_err(err)?;
        if f.state().map_err(err)?==&b && !blocks.is_empty() && a.generation==0 {
            f.consider_branch(&blocks,NOW).map_err(err)?;
        }
        if f.state().map_err(err)?!=&exact{return Err("seed differs from recovered state".into());}
        Ok(Self{fork:f,blocks,invalid:false})
    }
    fn summary(&self)->LabResult<Summary>{
        if self.invalid{return Err("node state poisoned".into());}
        Ok(Summary::from_state(self.fork.state().map_err(err)?,self.fork.anchor().map_err(err)?))
    }
    fn sync(&mut self,port:u16,local:u16)->LabResult<Summary>{
        if self.invalid{return Err("node state poisoned".into());}
        if port==local{return Err("self sync".into());}
        let blocks=fetch(port)?;
        let exact=replay(&blocks)?;
        // Canonical work, never advertised height/work from a peer.
        if exact.work()>self.fork.state().map_err(err)?.work(){
            self.fork.consider_branch(&blocks,NOW).map_err(err)?;
            if self.fork.state().map_err(err)?!=&exact{self.invalid=true;return Err("persisted state mismatch".into());}
            self.blocks=blocks;
        }
        self.summary()
    }
    fn request(&mut self,kind:u8,payload:&[u8],port:u16)->LabResult<(Vec<u8>,bool)>{
        match (kind,payload.len()) {
            (GET,0)=>{self.summary()?;Ok((encode_branch(&self.blocks)?,false))}
            (STATUS,0)=>Ok((self.summary()?.bytes(),false)),
            (SYNC,2)=>Ok((self.sync(u16::from_be_bytes(payload.try_into().unwrap()),port)?.bytes(),false)),
            (STOP,0)=>Ok((Vec::new(),true)),
            _=>Err("wrong command or length".into()),
        }
    }
}
fn read_bounded(p:&Path,max:usize)->LabResult<Vec<u8>>{
    let mut v=Vec::new();
    fs::File::open(p).map_err(err)?.take(max as u64+1).read_to_end(&mut v).map_err(err)?;
    if v.len()>max{return Err("local fixture limit".into());}Ok(v)
}
fn listen()->TcpListener{TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap()}
fn node_loop(dir:&Path)->LabResult<()>{
    let mut node=Node::start(dir)?;
    let listener=listen(); let port=listener.local_addr().map_err(err)?.port();
    listener.set_nonblocking(true).map_err(err)?;
    fs::write(dir.join("ready.tmp"),port.to_string()).map_err(err)?;
    fs::rename(dir.join("ready.tmp"),dir.join("ready")).map_err(err)?;
    // A test node expires after a bounded lifetime; no service left running.
    let until=Instant::now()+Duration::from_secs(900);
    loop {
        if Instant::now()>=until{return Err("node lifetime exceeded".into());}
        let (mut s,peer)=match listener.accept(){
            Ok(x)=>x,
            Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{thread::sleep(Duration::from_millis(10));continue;}
            Err(e)=>return Err(err(e)),
        };
        if !peer.ip().is_loopback(){continue;}
        let (k,p)=match receive(&mut s,NETWORK_TIMEOUT){Ok(x)=>x,Err(_)=>continue};
        match node.request(k,&p,port) {
            Ok((v,stop))=>{let _=send(&mut s,OK,&v,NETWORK_TIMEOUT);if stop{return Ok(());}}
            Err(_)=>{let _=send(&mut s,REJECT,&[],NETWORK_TIMEOUT);}
        }
    }
}

#[test]
fn private_node_child(){
    let Some(raw)=std::env::var_os("NOVBIT_TESTNET_LAB_ROOT") else{return;};
    let root=PathBuf::from(raw).canonicalize().unwrap();
    let tmp=std::env::temp_dir().canonicalize().unwrap();
    assert_eq!(root.parent(),Some(tmp.as_path()));
    assert!(root.file_name().unwrap().to_string_lossy().starts_with("novbit-testnet-lab-"));
    assert_eq!(fs::read(root.join("LAB_ONLY")).unwrap().as_slice(),SENTINEL);
    let name=std::env::var("NOVBIT_TESTNET_LAB_NODE").unwrap();
    assert!(matches!(name.as_str(),"node-a"|"node-b"|"node-c"));
    node_loop(&root.join(name)).unwrap();
}
struct Root(PathBuf);
impl Root {
    fn new()->Self{
        let t=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let n=SERIAL.fetch_add(1,Ordering::Relaxed);
        let p=std::env::temp_dir().join(format!("novbit-testnet-lab-{}-{t}-{n}",std::process::id()));
        fs::create_dir(&p).unwrap();fs::write(p.join("LAB_ONLY"),SENTINEL).unwrap();Self(p)
    }
    fn prepare(&self,name:&str,blocks:&[Block]){
        let d=self.0.join(name);fs::create_dir(&d).unwrap();fs::create_dir(d.join("journal")).unwrap();
        fs::write(d.join("seed.bin"),encode_branch(blocks).unwrap()).unwrap();
        fs::write(d.join("anchor.bin"),anchor_bytes(ActivationAnchor::from_trusted_base(&base()))).unwrap();
    }
    fn restart_config(&self,name:&str,blocks:&[Block],anchor:ActivationAnchor){
        let d=self.0.join(name);
        fs::remove_file(d.join("ready")).unwrap();
        fs::write(d.join("seed.bin"),encode_branch(blocks).unwrap()).unwrap();
        fs::write(d.join("anchor.bin"),anchor_bytes(anchor)).unwrap();
    }
}
impl Drop for Root{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
struct Process {child:Child,port:u16}
impl Process {
    fn start(root:&Root,name:&str)->Self{
        let d=root.0.join(name);assert!(!d.join("ready").exists());
        let child=Command::new(std::env::current_exe().unwrap())
            .args(["--exact",CHILD,"--nocapture","--test-threads=1"])
            .env("NOVBIT_TESTNET_LAB_ROOT",&root.0).env("NOVBIT_TESTNET_LAB_NODE",name)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::inherit()).spawn().unwrap();
        let mut process=Self{child,port:0};
        let until=Instant::now()+CONTROL_TIMEOUT;
        loop {
            if let Ok(p)=fs::read_to_string(d.join("ready")){
                process.port=p.parse::<u16>().unwrap();assert_ne!(process.port,0);return process;
            }
            if let Some(status)=process.child.try_wait().unwrap(){panic!("node {name} stopped: {status}");}
            assert!(Instant::now()<until,"node startup timeout: {name}");
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn status(&self)->Summary{Summary::parse(&call(self.port,STATUS,&[],CONTROL_TIMEOUT).unwrap()).unwrap()}
    fn sync(&self,peer:u16)->LabResult<Summary>{Summary::parse(&call(self.port,SYNC,&peer.to_be_bytes(),CONTROL_TIMEOUT)?)}
    fn stop(mut self){
        assert!(call(self.port,STOP,&[],CONTROL_TIMEOUT).unwrap().is_empty());
        let until=Instant::now()+Duration::from_secs(10);
        loop {
            if let Some(status)=self.child.try_wait().unwrap(){assert!(status.success());return;}
            assert!(Instant::now()<until,"node stop timeout");thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Process{fn drop(&mut self){let _=self.child.kill();let _=self.child.wait();}}
fn check(p:&Process,expected:&ConsensusState){
    let status=p.status();
    assert_eq!(status,Summary::from_state(expected,status.anchor));
    // Full comparison: actual received blocks replayed independently.
    assert_eq!(replay(&fetch(p.port).unwrap()).unwrap(),*expected);
}
fn current_marker(root:&Root,name:&str,g:u64)->PathBuf{
    root.0.join(name).join("journal").join(format!("active-{g:020}.nvb"))
}

#[test]
fn three_nodes_propagate_and_restart(){
    let root=Root::new();
    let (blocks,expected)=mine_chain(&base(),2,600);
    root.prepare("node-a",&blocks); root.prepare("node-b",&[]); root.prepare("node-c",&[]);
    let a=Process::start(&root,"node-a");let b=Process::start(&root,"node-b");let c=Process::start(&root,"node-c");
    assert_ne!(a.port,b.port);assert_ne!(b.port,c.port);assert_ne!(a.port,c.port);
    check(&a,&expected);check(&b,&base());check(&c,&base());
    // Node C is offline while B catches up, then it reconnects to B.
    let cold=c.status().anchor;c.stop();
    let bstatus=b.sync(a.port).unwrap();
    root.restart_config("node-c",&[],cold);
    let c=Process::start(&root,"node-c");check(&c,&base());
    let cstatus=c.sync(b.port).unwrap();
    check(&b,&expected);check(&c,&expected);
    assert_eq!(bstatus.anchor.generation,1);assert_eq!(cstatus.anchor.generation,1);
    assert!(current_marker(&root,"node-b",1).is_file());assert!(current_marker(&root,"node-c",1).is_file());
    println!("TESTNET_PASS three-independent-nodes-converged");
    b.stop();
    // The test controller retains the trusted anchor outside journal and
    // supplies the known branch for serving. No claim of production anchor/key management.
    root.restart_config("node-b",&blocks,bstatus.anchor);
    let b=Process::start(&root,"node-b");check(&b,&expected);assert_eq!(b.status(),bstatus);
    println!("TESTNET_PASS restart-replayed-persistent-state");
    b.stop();a.stop();c.stop();
    fs::remove_file(current_marker(&root,"node-b",1)).unwrap();
    assert!(PersistentForkChoice::open(&root.0.join("node-b/journal"),&base(),bstatus.anchor,NOW,LIMITS).is_err());
    println!("TESTNET_PASS retained-anchor-refuses-rollback");
}

#[test]
fn network_fork_choice_uses_work_not_length(){
    let root=Root::new();
    let b=base();
    let (long,ls)=mine_chain(&b,12,600);
    let (short,ss)=mine_chain(&b,11,150);
    assert!(ss.height()<ls.height());assert!(ss.work()>ls.work());assert_ne!(short[0].hash,long[0].hash);
    root.prepare("node-a",&long);root.prepare("node-b",&short);
    let a=Process::start(&root,"node-a");let p=Process::start(&root,"node-b");
    let before=fs::read(current_marker(&root,"node-a",1)).unwrap();
    let status=a.sync(p.port).unwrap();check(&a,&ss);
    assert_eq!(status.anchor.generation,2);
    assert_eq!(fs::read(current_marker(&root,"node-a",1)).unwrap(),before);
    println!("TESTNET_PASS shorter-higher-work-fork");
    // The first branch is available through an independent peer.
    let (port,server)=mock_response(OK,encode_branch(&long).unwrap());
    assert_eq!(a.sync(port).unwrap(),status);server.join().unwrap();check(&a,&ss);
    let no_change=a.sync(p.port).unwrap();assert_eq!(no_change,status);
    println!("TESTNET_PASS lower-and-equal-work-refused");
    a.stop();p.stop();
}
fn mock_raw(bytes:Vec<u8>)->(u16,thread::JoinHandle<()>){
    let l=listen();let p=l.local_addr().unwrap().port();l.set_nonblocking(true).unwrap();
    let h=thread::spawn(move||{
        let until=Instant::now()+NETWORK_TIMEOUT;
        let mut s=loop{
            match l.accept(){Ok((s,_))=>break s,
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{assert!(Instant::now()<until);thread::sleep(Duration::from_millis(10));}
                Err(e)=>panic!("{e}"),}
        };
        assert_eq!(receive(&mut s,NETWORK_TIMEOUT).unwrap(),(GET,Vec::new()));
        // Receiver may close immediately on an invalid header; no false success claim.
        let _=write_deadline(&mut s,&bytes,Instant::now()+NETWORK_TIMEOUT);
        let _=s.shutdown(Shutdown::Write);
    });
    (p,h)
}
fn mock_response(kind:u8,body:Vec<u8>)->(u16,thread::JoinHandle<()>){
    let mut raw=header(kind,body.len() as u32).to_vec();raw.extend_from_slice(&body);mock_raw(raw)
}
#[test]
fn malformed_and_foreign_peers_cannot_change_state(){
    let root=Root::new();root.prepare("node-a",&[]);
    let a=Process::start(&root,"node-a");let original=a.status();
    let mut wrong=header(OK,0).to_vec();wrong[8]^=1;
    let oversized=header(OK,MAX_FRAME as u32+1).to_vec();
    let truncated=header(OK,4).to_vec();
    let mut trailing=header(OK,0).to_vec();trailing.push(0);
    for raw in [wrong,oversized,truncated,trailing] {
        let (port,t)=mock_raw(raw);assert!(a.sync(port).is_err());t.join().unwrap();assert_eq!(a.status(),original);
    }
    println!("TESTNET_PASS invalid-transport-four-cases");
    let mut wrong_magic=header(STATUS,0).to_vec();wrong_magic[0]^=1;
    let mut wrong_id=header(STATUS,0).to_vec();wrong_id[8]^=1;
    let mut extra=header(STATUS,0).to_vec();extra.push(9);
    for raw in [wrong_magic,wrong_id,header(STATUS,MAX_FRAME as u32+1).to_vec(),
                header(STATUS,1).to_vec(),extra] {
        let mut stream=connect(a.port).unwrap();
        let _=write_deadline(&mut stream,&raw,Instant::now()+NETWORK_TIMEOUT);
        let _=stream.shutdown(Shutdown::Write);
        assert!(receive(&mut stream,NETWORK_TIMEOUT).is_err());
        assert_eq!(a.status(),original);
    }
    println!("TESTNET_PASS invalid-inbound-five-cases");
    for bytes in [(MAX_BLOCKS as u32+1).to_be_bytes().to_vec(),vec![0,0,0,0,1],vec![0,0,0,1,0,0,0,0]] {
        let (port,t)=mock_response(OK,bytes);assert!(a.sync(port).is_err());t.join().unwrap();assert_eq!(a.status(),original);
    }
    println!("TESTNET_PASS invalid-branch-three-cases");
    let foreign=ConsensusState::experimental_reference([7;32],100_000).unwrap();
    let (bad,_)=mine_chain(&foreign,1,600);
    let (port,t)=mock_response(OK,encode_branch(&bad).unwrap());
    assert!(a.sync(port).is_err());t.join().unwrap();assert_eq!(a.status(),original);
    assert!(a.sync(a.port).is_err());
    assert!(call(a.port,0x55,&[],CONTROL_TIMEOUT).is_err());
    check(&a,&base());
    assert_eq!(fs::read_dir(root.0.join("node-a/journal")).unwrap().count(),0);
    println!("TESTNET_PASS foreign-chain-self-sync-unknown-command");
    a.stop();
}
