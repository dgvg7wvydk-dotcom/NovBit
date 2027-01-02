//! Exercise the actual standalone Rust binary in separate disposable processes.
#![cfg(any(unix,windows))]
use std::{
    fs,io::{BufRead,BufReader},path::{Path,PathBuf},process::{Child,Command,Output,Stdio},
    sync::mpsc,thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH},
};
const BIN:&str=env!("CARGO_BIN_EXE_novbit_p2p_lab01");
struct Root(PathBuf);
impl Root{
    fn new()->Self{
        let t=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p=std::env::temp_dir().join(format!("novbit-p2p-cli-{}-{t}",std::process::id()));
        fs::create_dir(&p).unwrap();Self(p)
    }
}
impl Drop for Root{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn cmd(args:&[&str])->Output{Command::new(BIN).args(args).output().unwrap()}
fn text(out:Output)->String{
    assert!(out.status.success(),"{}",String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}
fn val<'a>(s:&'a str,k:&str)->&'a str{
    s.split_whitespace().find_map(|x|x.strip_prefix(k)).unwrap()
}
struct N{path:PathBuf,key:String,initial:String,anchor:String}
impl N{
    fn new(root:&Root,name:&str)->Self{
        let path=root.0.join(name);
        let s=text(cmd(&["init",path.to_str().unwrap()]));
        let initial=val(&s,"ANCHOR=").to_owned();
        Self{path,key:val(&s,"PUBLIC_KEY=").to_owned(),anchor:initial.clone(),initial}
    }
    fn p(&self)->&str{self.path.to_str().unwrap()}
    fn allow(&self,address:&str,peer:&N){fs::write(self.path.join("peers.txt"),format!("{address} {}\n",peer.key)).unwrap();}
    fn mine(&mut self,count:&str){
        let s=text(cmd(&["mine",self.p(),&self.anchor,count]));
        self.anchor=val(&s,"ANCHOR=").to_owned();
    }
    fn sync(&mut self,address:&str)->String{
        let s=text(cmd(&["sync",self.p(),&self.anchor,address]));
        self.anchor=val(&s,"ANCHOR=").to_owned();s
    }
    fn status(&self)->String{text(cmd(&["status",self.p(),&self.anchor]))}
}
struct Server{child:Child,address:String}
impl Server{
    fn start(n:&N,count:&str)->Self{
        let mut child=Command::new(BIN).args(["serve",n.p(),&n.anchor,"127.0.0.1:0",count,"120"])
            .stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
        let stdout=child.stdout.take().unwrap();let(tx,rx)=mpsc::channel();
        thread::spawn(move||{
            for line in BufReader::new(stdout).lines(){
                let Ok(line)=line else{break;};
                if let Some(a)=line.strip_prefix("READY="){let _=tx.send(a.to_string());}
            }
        });
        let mut s=Self{child,address:String::new()};
        s.address=rx.recv_timeout(Duration::from_secs(60)).expect("server ready");
        s
    }
    fn finish(mut self){
        let until=Instant::now()+Duration::from_secs(60);
        loop{
            if let Some(status)=self.child.try_wait().unwrap(){assert!(status.success());return;}
            assert!(Instant::now()<until,"server did not stop");
            thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Server{fn drop(&mut self){if self.child.try_wait().ok().flatten().is_none(){let _=self.child.kill();let _=self.child.wait();}}}
fn same_state(a:&N,b:&N){
    let sa=a.status();let sb=b.status();
    for k in ["HEIGHT=","TIP=","WORK=","ISSUED_ACCOUNTING=","UTXO="]{assert_eq!(val(&sa,k),val(&sb,k),"{k}");}
}
#[test]
fn three_nodes_authenticate_sync_persist_and_reopen(){
    let r=Root::new();let mut a=N::new(&r,"a");let mut b=N::new(&r,"b");let mut c=N::new(&r,"c");
    a.mine("2");a.allow("127.0.0.1:1",&b);
    let s=Server::start(&a,"1");b.allow(&s.address,&a);assert!(b.sync(&s.address).contains("CHANGED=true"));s.finish();
    same_state(&a,&b);
    b.allow("127.0.0.1:1",&c);let s=Server::start(&b,"1");
    c.allow(&s.address,&b);assert!(c.sync(&s.address).contains("CHANGED=true"));s.finish();
    same_state(&a,&c);
    assert!(!cmd(&["status",b.p(),&b.initial]).status.success());
    // Each status is a new process which fully replays its own journal.
    assert_eq!(val(&c.status(),"HEIGHT="),"95");
    println!("P2P_PASS three-process-persistent-propagation");
}
#[test]
fn unknown_peer_refused_and_authorized_peer_accepted(){
    let r=Root::new();let mut a=N::new(&r,"a");let mut b=N::new(&r,"b");let c=N::new(&r,"c");
    a.mine("1");a.allow("127.0.0.1:1",&b);
    let s=Server::start(&a,"2");c.allow(&s.address,&a);
    assert!(!cmd(&["sync",c.p(),&c.anchor,&s.address]).status.success());
    assert_eq!(val(&c.status(),"HEIGHT="),"93");
    b.allow(&s.address,&a);assert!(b.sync(&s.address).contains("CHANGED=true"));s.finish();
    same_state(&a,&b);
    println!("P2P_PASS unknown-peer-refused");
}
#[test]
fn equal_work_no_activation_and_bad_pin_refused(){
    let r=Root::new();let mut a=N::new(&r,"a");let mut b=N::new(&r,"b");let c=N::new(&r,"c");
    a.mine("1");a.allow("127.0.0.1:1",&b);
    let s=Server::start(&a,"3");b.allow(&s.address,&a);b.sync(&s.address);
    let accepted=b.anchor.clone();let out=b.sync(&s.address);
    assert!(out.contains("CHANGED=false"));assert_eq!(b.anchor,accepted);
    b.allow(&s.address,&c);
    assert!(!cmd(&["sync",b.p(),&b.anchor,&s.address]).status.success());s.finish();
    same_state(&a,&b);
    println!("P2P_PASS wrong-pin-and-equal-work");
}
#[test]
fn storage_tamper_stale_anchor_and_public_binding_refused(){
    let r=Root::new();let mut a=N::new(&r,"a");let b=N::new(&r,"b");
    a.mine("1");a.allow("127.0.0.1:1",&b);
    assert!(!cmd(&["serve",a.p(),&a.anchor,"0.0.0.0:0","1","1"]).status.success());
    assert!(!cmd(&["serve",a.p(),&a.anchor,"8.8.8.8:0","1","1"]).status.success());
    assert!(!cmd(&["init",a.p()]).status.success());
    assert!(!cmd(&["status",a.p(),&a.initial]).status.success());
    let tip=val(&a.status(),"TIP=").to_owned();let file=a.path.join("bundles").join(format!("branch-{tip}.bin"));
    let mut data=fs::read(&file).unwrap();let n=data.len();data[n-1]^=1;fs::write(&file,data).unwrap();
    assert!(!cmd(&["status",a.p(),&a.anchor]).status.success());
    println!("P2P_PASS storage-and-address-guardrails");
}
