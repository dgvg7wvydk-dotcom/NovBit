//! Executable pull-only private-network candidate. NO MAINNET.
#![forbid(unsafe_code)]
#[path="novbit_p2p_lab01/wire.rs"] mod wire;
#[path="novbit_p2p_lab01/store.rs"] mod store;
#[cfg(any(test,feature="demo_tx"))]
#[path="novbit_p2p_lab01/demo.rs"] #[cfg_attr(not(feature="demo_tx"),allow(dead_code))] mod demo;

use std::{io::{self,Write},net::TcpListener,path::Path,thread,time::{Duration,Instant}};
use wire::{err,R};

const MAX_DROPPED:usize=4096;
#[cfg(not(feature="preuves_agregees"))]
const RULES:&str="Only loopback/RFC1918, signed peer requests; neither RPC nor ordinary transactions nor mainnet.";
#[cfg(feature="preuves_agregees")]
const RULES:&str="  tx-count <dir> <generation:digest>\n  utxo-list <dir> <generation:digest>\nAGREG01 profile: blocks containing ordinary transactions are fully validated, in every build of this profile.\nOnly loopback/RFC1918, signed peer requests; no RPC, no wallet, no mempool, no relay of unconfirmed transactions, no mainnet.";
#[cfg(feature="demo_tx")]
const DEMO:&str="\nBuilt with demo_tx (laboratory block producers, same validity rules):\n  mine-spend <dir> <generation:digest>\n  mine-limits <dir> <generation:digest>   (several minutes)";
#[cfg(not(feature="demo_tx"))]
const DEMO:&str="";
const USAGE:&str="NOVBIT P2P LAB01 — synthetic rewards only\n  init <new-dir>\n  pubkey <dir>\n  status <dir> <generation:digest>\n  mine <dir> <generation:digest> <1..16>\n  serve <dir> <generation:digest> <private-ip:port> <max-sessions 1..128> <seconds 1..1800>\n  sync <dir> <generation:digest> <peer-ip:port>\n  inspect <dir>   (read-only report of the journal anchor; never accepted automatically)\nExact anchor retained by operator outside node directory. Configure peers.txt with IPv4:port and public key.";
fn usage()->String{format!("{USAGE}\n{RULES}{DEMO}")}
fn run(args:&[String])->R<()>{
    let get=|i:usize|args.get(i).map(String::as_str).ok_or("missing argument".to_string());
    let cmd=get(1)?;
    if cmd=="help"||cmd=="--help"{println!("{}",usage());return Ok(());}
    if cmd=="network"{ // LAB02: read-only report of the compiled network identity
        println!("NETWORK={} P2P_CHAIN_ID={}",String::from_utf8_lossy(novbit_bulletproofs::transaction_intent::NETWORK),wire::hex(&wire::chain_id()));
        return Ok(());
    }
    let root=Path::new(get(2)?);
    match(cmd,args.len()){
        ("init",3)=>{
            let(k,a)=store::init(root)?;
            println!("PUBLIC_KEY={}\nANCHOR={}",wire::hex(&k),store::anchor_string(a));Ok(())
        }
        ("inspect",3)=>{println!("{}",store::inspect(root)?);Ok(())}
        ("pubkey",3)=>{println!("PUBLIC_KEY={}",wire::hex(&store::load_key(root)?.verifying_key().to_bytes()));Ok(())}
        ("status",4)=>{let s=store::Store::open(root,store::parse_anchor(get(3)?)?)?;println!("{}",s.status()?);Ok(())}
        ("mine",5)=>{
            let mut s=store::Store::open(root,store::parse_anchor(get(3)?)?)?;
            let n=get(4)?.parse::<usize>().map_err(err)?;
            if !s.mine(n)?{return Err("candidate did not exceed work".into());}
            println!("SYNTHETIC_MINING_OK {}",s.status()?);Ok(())
        }
        #[cfg(feature="demo_tx")]
        ("mine-spend"|"mine-limits",4)=>{ // laboratory: synthetic payments in real blocks
            let mut s=store::Store::open(root,store::parse_anchor(get(3)?)?)?;
            if !s.mine_demo(cmd=="mine-limits")?{return Err("candidate did not exceed work".into());}
            println!("SYNTHETIC_SPEND_OK TX={} {}",s.transactions(),s.status()?);Ok(())
        }
        #[cfg(feature="preuves_agregees")]
        ("tx-count",4)=>{let s=store::Store::open(root,store::parse_anchor(get(3)?)?)?;println!("TX={}",s.transactions());Ok(())}
        #[cfg(feature="preuves_agregees")]
        ("utxo-list",4)=>{let s=store::Store::open(root,store::parse_anchor(get(3)?)?)?;print!("{}",s.utxo_list()?);Ok(())}
        ("sync",5)=>{
            let key=store::load_key(root)?;let peers=store::load_peers(root,&key)?;
            let target=wire::address(get(4)?,false)?;
            let peer=peers.iter().find(|p|p.address==target).ok_or("peer not configured")?;
            let mut s=store::Store::open(root,store::parse_anchor(get(3)?)?)?;
            let body=wire::fetch(peer,&key)?;
            let changed=s.adopt(&body)?;
            println!("SYNC_OK CHANGED={} {}",changed,s.status()?);Ok(())
        }
        ("serve",7)=>{
            let key=store::load_key(root)?;let peers=store::load_peers(root,&key)?;
            let s=store::Store::open(root,store::parse_anchor(get(3)?)?)?;
            let addr=wire::address(get(4)?,true)?;
            let count=get(5)?.parse::<usize>().map_err(err)?;
            let seconds=get(6)?.parse::<u64>().map_err(err)?;
            if !(1..=128).contains(&count)||!(1..=1800).contains(&seconds)||peers.is_empty(){return Err("serve limits or empty allowlist".into());}
            let body=s.body()?;
            let l=TcpListener::bind(addr).map_err(err)?;l.set_nonblocking(true).map_err(err)?;
            println!("READY={}",l.local_addr().map_err(err)?);io::stdout().flush().map_err(err)?;
            let end=Instant::now()+Duration::from_secs(seconds);let mut sessions=0;let mut dropped=0usize;
            while sessions<count&&dropped<MAX_DROPPED&&Instant::now()<end{
                match l.accept(){
                    Ok((stream,remote)) if !wire::listed_source(&remote,&peers)=>{
                        // CLAUDE P2P-1: dropped before reading a byte; does not consume the session budget.
                        dropped+=1;drop(stream);eprintln!("CONNECTION_DROPPED_UNLISTED_SOURCE");
                    }
                    Ok((mut stream,remote))=>{
                        sessions+=1;
                        stream.set_nonblocking(false).map_err(err)?;
                        match wire::serve_one(&mut stream,remote,&key,&peers,&body){
                            Ok(())=>println!("AUTHENTICATED_BRANCH_SERVED"),
                            Err(_)=>eprintln!("SESSION_REFUSED"), // no key, signature or arbitrary remote payload logged
                        }
                    }
                    Err(e) if e.kind()==io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(10)),
                    Err(e)=>return Err(err(e)),
                }
            }
            println!("SERVER_STOPPED SESSIONS={sessions} DROPPED={dropped}");Ok(())
        }
        _=>Err(usage()),
    }
}
fn main(){
    let args:Vec<String>=std::env::args().collect();
    if let Err(e)=run(&args){eprintln!("LAB_REFUSED: {e}");std::process::exit(1);}
}
