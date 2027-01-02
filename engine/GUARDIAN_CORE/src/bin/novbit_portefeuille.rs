//! NOVBIT minimal wallet, Windows and Linux. Laboratory only, NO MAINNET.
//! Keys never leave this program: the node only receives public addresses and finished transactions.
//! Signed transactions are written on disk BEFORE they are sent, and offered again until confirmed.
#![forbid(unsafe_code)]
#[path="novbit_p2p_lab01/wire.rs"] #[allow(dead_code)] mod wire;
#[path="novbit_node01/reseau.rs"] #[allow(dead_code)] mod reseau;
#[path="novbit_node01/client.rs"] #[allow(dead_code)] mod client;
use std::{collections::HashMap,fs,io::{self,BufRead,Read,Write},path::{Path,PathBuf}};
use novbit_bulletproofs::{block_codec_r1c11a::{decode_transaction,encode_transaction},hybride01::{signer,sortie,Cle},portefeuille01::*,transaction::SignedTransaction,transaction_intent::{Id,TransactionIntent,MAX_INPUTS,NETWORK,VERSION}};
use zeroize::Zeroizing;
use client::Client;use wire::err;
pub type R<T>=Result<T,String>;
/// Unused addresses searched after the last known one.
const ECART:u32=100;
/// After a restore: the backup text does not say how many addresses were used, and spent ones leave no trace in the coins.
const PROFOND:u32=10_000;
/// Blocks after which a confirmed or impossible payment leaves the list.
const SUIVI:u64=120;const POUSSIERE:u64=10_000;
const USAGE:&str="novbit_portefeuille, laboratory only, NO MAINNET\n  create  <file>                      new wallet\n  restore <file>                      from a backup text\n  backup  <file>                      shows the secret backup text\n  address <file> [new]\n  balance <file> <node-directory>\n  send    <file> <node-directory> <address> <amount> [rate=<units per byte>]\n                                     balance and send accept deep=<n>: search n addresses further\n  follow  <file> <node-directory>     offers unconfirmed payments again\n  check   <address>\nOptions: password=stdin (first line of standard input), yes (no question asked)";
struct App{opts:Vec<String>}
impl App{
    fn a(&self,x:&str)->bool{self.opts.iter().any(|o|o==x)}
    fn mot(&self,question:&str)->R<Zeroizing<String>>{if self.a("password=stdin"){return ligne();}rpassword::prompt_password(question).map(Zeroizing::new).map_err(err)}
    fn nouveau_mot(&self)->R<Zeroizing<String>>{let m=self.mot("New password (10 characters at least): ")?;if !self.a("password=stdin")&&*self.mot("Same password again: ")?!=*m{return Err("the two passwords differ".into());}Ok(m)}
    fn oui(&self,q:&str)->R<()>{if self.a("yes"){return Ok(());}print!("{q} Type YES to continue: ");io::stdout().flush().map_err(err)?;if ligne()?.trim()=="YES"{Ok(())}else{Err("cancelled, nothing sent".into())}}
}
fn ligne()->R<Zeroizing<String>>{let mut s=Zeroizing::new(String::new());io::stdin().lock().read_line(&mut s).map_err(err)?;while s.ends_with(['\n','\r']){s.pop();}Ok(s)}
/// Complete new content, durable, then swapped: a crash leaves the old file or the new one, never a mixture.
/// One single program at a time on this wallet file, from before it exists. The system frees the lock by itself if the program dies.
fn verrouiller(p:&Path)->R<fs::File>{let mut o=fs::OpenOptions::new();o.read(true).write(true).create(true).truncate(false);#[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.mode(0o600);}let f=o.open(voisin(p,".lock")).map_err(err)?;f.try_lock().map_err(|_|"this wallet is already used by another program: wait for it to finish")?;
    // temporary files of a program killed in the middle of a write: nobody else can be using them now
    let d=p.parent().filter(|d|!d.as_os_str().is_empty()).unwrap_or(Path::new("."));let nom=format!("{}.",p.file_name().ok_or("file name")?.to_string_lossy());for x in fs::read_dir(d).map_err(err)?.flatten(){let n=x.file_name();let n=n.to_string_lossy();if n.strip_prefix(&nom).map(|r|r.strip_prefix("sent.").unwrap_or(r)).and_then(|r|r.strip_suffix(".tmp")).is_some_and(|h|h.len()==32&&h.bytes().all(|c|c.is_ascii_hexdigit())){let _=fs::remove_file(x.path());}}Ok(f)}
/// Whole file or nothing. The temporary name is drawn at random and must not exist: two programs can never write in the same one.
fn ecrire(p:&Path,b:&[u8],neuf:bool)->R<()>{if neuf&&p.exists(){return Err("this file already exists: nothing written".into());}let mut h=[0u8;16];rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng,&mut h).map_err(err)?;let t=voisin(p,&format!(".{}.tmp",h.iter().map(|x|format!("{x:02x}")).collect::<String>()));
    let r=(||{let mut o=fs::OpenOptions::new();o.write(true).create_new(true);#[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;o.mode(0o600);}let mut f=o.open(&t).map_err(err)?;f.write_all(b).map_err(err)?;f.sync_all().map_err(err)?;drop(f);
        if neuf{fs::hard_link(&t,p).map_err(|_|"this file already exists, or this disk cannot create it safely")?;}else{fs::rename(&t,p).map_err(err)?;}Ok::<(),String>(())})();if neuf||r.is_err(){let _=fs::remove_file(&t);}r?;
    #[cfg(unix)] if let Some(d)=p.parent(){fs::File::open(if d.as_os_str().is_empty(){Path::new(".")}else{d}).and_then(|d|d.sync_all()).map_err(err)?;}Ok(())}
/// `_verrou`: one single program at a time on this wallet. The system frees it by itself if the program dies.
struct Porte{p:PathBuf,c:Coffre,mot:Zeroizing<String>,_verrou:fs::File}
/// `confirme`: height of the block where it was last seen, 0 if none. `conflit`: height since which it cannot be mined, 0 if it can.
struct Envoi{t:SignedTransaction,confirme:u64,conflit:u64}
fn voisin(p:&Path,s:&str)->PathBuf{let mut t=p.as_os_str().to_owned();t.push(s);t.into()}
struct Piece{id:Id,cle:(u32,u32),v:u64,h:u64}
impl Porte{
    fn ouvrir(p:&str,app:&App)->R<Self>{if !Path::new(p).exists(){return Err("wallet file not found".into());}let verrou=verrouiller(Path::new(p))?;
        let mut b=vec![];fs::File::open(p).map_err(|_|"wallet file not found")?.take(4096).read_to_end(&mut b).map_err(err)?;let mot=app.mot("Password: ")?;Ok(Self{p:p.into(),c:Coffre::dechiffrer(&b,&mot)?,mot,_verrou:verrou})}
    fn garder(&self)->R<()>{ecrire(&self.p,&self.c.chiffrer(&self.mot)?,false)}
    fn envois(&self)->PathBuf{voisin(&self.p,".sent")}
    /// All coins of this wallet, seen at ONE position of the chain; the next free index moves past every address already used on the chain.
    fn pieces(&mut self,c:&Client,app:&App)->R<(u64,Vec<Piece>)>{let marque=voisin(&self.p,".deep");let ecart=match app.opts.iter().find_map(|o|o.strip_prefix("deep=")){Some(x)=>x.parse::<u32>().map_err(err)?.clamp(ECART,1_000_000),None if marque.exists()=>PROFOND,None=>ECART};if ecart>ECART{println!("Searching {ecart} addresses further, please wait.");}
        let avant=self.c.prochain;for _ in 0..10{self.c.prochain=avant;if let Some(r)=self.relever(c,ecart)?{if self.c.prochain!=avant{self.garder()?;}let _=fs::remove_file(&marque);return Ok(r);}}self.c.prochain=avant;Err("the chain moves too fast, try again".into())}
    /// None: a block arrived between two answers, everything is asked again.
    fn relever(&mut self,c:&Client,ecart:u32)->R<Option<(u64,Vec<Piece>)>>{let mut v:Vec<Piece>=vec![];let mut vu:Option<(u64,Vec<u8>)>=None;let mut i=0u32;
        while i<self.c.prochain.saturating_add(ecart){let k:Vec<(Id,u32)>=(i..i+100).map(|k|(self.c.cle(k).proprietaire(),k)).collect();let q:HashMap<Id,u32>=k.iter().copied().collect();let mut suite=vec![0u8;36];
            loop{let mut d=suite.clone();for x in &k{d.extend(x.0);}let r=c.demander(reseau::PIECES,&d)?;if r.len()<77||(r.len()-77)%80!=0{return Err("node answer".into());}let ici=(u64::from_le_bytes(r[..8].try_into().unwrap()),r[8..40].to_vec());if vu.get_or_insert_with(||ici.clone())!=&ici{return Ok(None);}
                for x in r[77..].chunks(80){let n=|a:usize|u64::from_le_bytes(x[a..a+8].try_into().unwrap());let k=*q.get(&x[32..64]).ok_or("node answer: coin of somebody else")?;self.c.prochain=self.c.prochain.max(k+1);v.push(Piece{id:x[..32].try_into().unwrap(),cle:(self.c.compte,k),v:n(64),h:n(72)});}
                if r[40]==0{break;}if r[41..77]==suite[..]{return Err("node answer".into());}suite=r[41..77].to_vec();}i+=100;}
        let mut ids=std::collections::HashSet::new();if !v.iter().all(|p|ids.insert(p.id)){return Ok(None);}Ok(Some((vu.map_or(0,|x|x.0),v)))}
    /// "NVBSENT2" | for each: length (4) | transaction | confirmed (8) | conflict (8). The former version, without heights, is still read.
    fn lire_envois(&self)->R<Vec<Envoi>>{const E:&str=".sent file damaged";let b=match fs::read(self.envois()){Ok(b)=>b,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(vec![]),Err(e)=>return Err(err(e))};let v2=b.starts_with(b"NVBSENT2");let(mut i,mut v)=(if v2{8}else{0},vec![]);
        while i<b.len(){let l=u32::from_le_bytes(b.get(i..i+4).ok_or(E)?.try_into().unwrap())as usize;let t=decode_transaction(b.get(i+4..i+4+l).ok_or(E)?).map_err(|_|E)?;i+=4+l;let(mut confirme,mut conflit)=(0,0);if v2{let x=b.get(i..i+16).ok_or(E)?;confirme=u64::from_le_bytes(x[..8].try_into().unwrap());conflit=u64::from_le_bytes(x[8..].try_into().unwrap());i+=16;}v.push(Envoi{t,confirme,conflit});}Ok(v)}
    fn garder_envois(&self,v:&[Envoi])->R<()>{let mut b=b"NVBSENT2".to_vec();for x in v{let o=encode_transaction(&x.t).map_err(err)?;b.extend((o.len() as u32).to_le_bytes());b.extend(o);b.extend(x.confirme.to_le_bytes());b.extend(x.conflit.to_le_bytes());}ecrire(&self.envois(),&b,false)}
}
/// One line per payment, in plain words, and what to keep. Order matters: a payment can depend on an earlier one of the list.
/// - confirmed: kept until SUIVI blocks cover it;  - no longer confirmed after a reorganisation: waiting again, offered again;
/// - one of its coins exists nowhere: CONFLICT. It cannot be mined as things stand. Its other coins become usable again, and a payment that uses
///   one of them can never be mined together with this one. It is watched for SUIVI blocks more, because a reorganisation could revive it.
/// The answers for all payments, seen at ONE position of the chain: (its height, status of each, state of its coins).
fn examiner(c:&Client,v:&[&SignedTransaction])->R<(u64,Vec<(u64,Vec<u8>)>)>{'encore:for _ in 0..10{let mut vu:Option<Vec<u8>>=None;let mut l=vec![];for t in v{let r=c.demander(reseau::EXAMEN,&encode_transaction(t).map_err(err)?)?;if r.len()!=48+t.intent.inputs.len(){return Err("node answer".into());}if vu.get_or_insert_with(||r[8..48].to_vec())[..]!=r[8..48]{continue 'encore;}l.push((u64::from_le_bytes(r[..8].try_into().unwrap()),r[48..].to_vec()));}
        return Ok((vu.map_or(0,|x|u64::from_le_bytes(x[..8].try_into().unwrap())),l));}Err("the chain moves too fast, try again".into())}
fn suivre(c:&Client,v:Vec<Envoi>)->R<Vec<Envoi>>{let(h,vus)=examiner(c,&v.iter().map(|x|&x.t).collect::<Vec<_>>())?;let mut reste:Vec<Envoi>=vec![];let mut attendues=std::collections::HashSet::new();
    for(mut x,(k,pieces)) in v.into_iter().zip(vus){let i=wire::hex(&x.t.intent.intent_id()?);
        if k>1{let n=h.saturating_sub(k)+1;println!("{i} confirmed {n} time(s){}",if x.confirme>0&&x.confirme!=k{", in another block than before"}else{""});x.confirme=k;x.conflit=0;if n<SUIVI{reste.push(x);}continue;}
        // the node only remembers the last 2 016 blocks
        if k==0&&x.confirme>0&&h>=x.confirme+1_900{println!("{i} confirmed long ago");continue;}
        if x.confirme>0{println!("{i} NO LONGER CONFIRMED: the chain was reorganised, the payment waits again");x.confirme=0;}
        if k==1{x.conflit=0;println!("{i} waiting for a block");attendues.extend(x.t.output_ids.iter().copied());reste.push(x);continue;}
        let absente=x.t.intent.inputs.iter().zip(&pieces).any(|(e,s)|*s==0&&!attendues.contains(e));
        if absente{if x.conflit==0{x.conflit=h;}println!("{i} CONFLICT: one of its coins was spent by another transaction, or no longer exists. This payment cannot be mined as things stand; its other coins can be used again.\n  Check with the receiver before paying a second time.");if h<x.conflit+SUIVI{reste.push(x);}else{println!("  no longer followed");}continue;}
        x.conflit=0;println!("{i} {}",offrir(c,&x.t)?);attendues.extend(x.t.output_ids.iter().copied());reste.push(x);}Ok(reste)}
fn offrir(c:&Client,t:&SignedTransaction)->R<&'static str>{let o=encode_transaction(t).map_err(err)?;let mut q=(o.len() as u32).to_le_bytes().to_vec();q.extend(o);Ok(match c.demander(reseau::TX,&q)?.first(){Some(0)=>"accepted by the node, waiting for a block",Some(1)=>"already known by the node",Some(2)=>"not possible yet; use `follow` later",_=>"refused by the node: another waiting payment uses the same coin, or the fee is too low"})}
fn taille(e:usize,cles:usize,s:usize)->u64{(4+NETWORK.len()+4+4+32*e+4+41*s+8+4+32*s+4+5357*cles)as u64}
fn run(args:Vec<String>)->R<()>{
    let(opts,a):(Vec<String>,Vec<String>)=args.into_iter().skip(1).partition(|x|x=="yes"||x.starts_with("password=")||x.starts_with("deep=")||x.starts_with("rate="));let app=App{opts};let g=|i:usize|a.get(i).map(String::as_str).ok_or(USAGE.to_string());
    match g(0)?{
        "check"=>{lire_adresse(g(1)?)?;println!("VALID LABORATORY ADDRESS");Ok(())}
        "create"=>{let p=g(1)?;let _verrou=verrouiller(Path::new(p))?;if Path::new(p).exists(){return Err("this file already exists: nothing written".into());}let mot=app.nouveau_mot()?;let c=Coffre{graine:Graine::nouvelle()?,compte:0,prochain:1};ecrire(Path::new(p),&c.chiffrer(&mot)?,true)?;println!("WALLET CREATED\nADDRESS {}\nNow run `backup`, copy the text on paper, and test `restore` before receiving anything.",adresse(&c.cle(0).proprietaire()));Ok(())}
        "restore"=>{let p=g(1)?;let _verrou=verrouiller(Path::new(p))?;if Path::new(p).exists(){return Err("this file already exists: nothing written".into());}let mot=app.nouveau_mot()?;let t=if app.a("password=stdin"){ligne()?}else{Zeroizing::new(rpassword::prompt_password("Backup text: ").map_err(err)?)};let c=Coffre{graine:Graine::restaurer(t.trim())?,compte:0,prochain:1};
            // the mark first, durable: a restored wallet that would not know it was restored could give again an address already used. Alone, the mark harms nothing
            ecrire(&voisin(Path::new(p),".deep"),b"",false)?;ecrire(Path::new(p),&c.chiffrer(&mot)?,true)?;println!("WALLET RESTORED\nFIRST ADDRESS {}\nNow run `balance`: the first search covers 10 000 addresses.",adresse(&c.cle(0).proprietaire()));Ok(())}
        "backup"=>{let w=Porte::ouvrir(g(1)?,&app)?;app.oui("Whoever reads the next line can take everything. No camera, no screenshot, no cloud.")?;println!("{}",*w.c.graine.sauvegarde());Ok(())}
        "address"=>{let mut w=Porte::ouvrir(g(1)?,&app)?;if voisin(&w.p,".deep").exists(){return Err("restored wallet: run `balance` first, or an address already used could be given again".into());}if a.get(2).map(String::as_str)==Some("new"){w.c.prochain=w.c.prochain.checked_add(1).ok_or("index")?;w.garder()?;}println!("{}",adresse(&w.c.cle(w.c.prochain-1).proprietaire()));Ok(())}
        "balance"=>{let mut w=Porte::ouvrir(g(1)?,&app)?;let(h,v)=w.pieces(&Client::ouvrir(g(2)?)?,&app)?;let s=|f:&dyn Fn(&Piece)->bool|ecrire_montant(v.iter().filter(|p|f(p)).map(|p|p.v).sum());println!("HEIGHT {h}\nAVAILABLE {}\nIMMATURE REWARDS {}\nNOT YET MINED {}\nCOINS {}",s(&|p|p.h>0&&p.h<=h+1),s(&|p|p.h>h+1),s(&|p|p.h==0),v.len());Ok(())}
        "follow"=>{let w=Porte::ouvrir(g(1)?,&app)?;let c=Client::ouvrir(g(2)?)?;let v=suivre(&c,w.lire_envois()?)?;w.garder_envois(&v)}
        "send"=>{let mut w=Porte::ouvrir(g(1)?,&app)?;let c=Client::ouvrir(g(2)?)?;let vers=lire_adresse(g(3)?)?;let montant=lire_montant(g(4)?)?;if montant<POUSSIERE{return Err("amount too small".into());}
            let taux:u64=app.opts.iter().find_map(|o|o.strip_prefix("rate=")).unwrap_or("2").parse().map_err(err)?;if !(1..=1000).contains(&taux){return Err("rate between 1 and 1000".into());}
            let(h,mut v)=w.pieces(&c,&app)?;let deja:std::collections::HashSet<Id>=w.lire_envois()?.iter().filter(|x|x.conflit==0).flat_map(|x|x.t.intent.inputs.clone()).collect();
            v.retain(|p|p.h>0&&p.h<=h+1&&!deja.contains(&p.id));v.sort_by_key(|p|std::cmp::Reverse(p.v)); // coins of an unconfirmed payment are never used twice
            let(mut pris,mut somme)=(vec![],0u64);let mut frais=0;for p in v{if somme>=montant+frais&&!pris.is_empty(){break;}somme+=p.v;pris.push(p);if pris.len()>MAX_INPUTS{return Err("too many small coins for one payment; send less".into());}let mut k:Vec<u32>=pris.iter().map(|p:&Piece|p.cle.1).collect();k.sort_unstable();k.dedup();frais=taille(pris.len(),k.len(),2)*taux;}
            if somme<montant+frais{return Err(format!("not enough available: {} NVB, fee {} NVB",ecrire_montant(somme),ecrire_montant(frais)));}
            let mut reste=somme-montant-frais;if reste<POUSSIERE{frais+=reste;reste=0;}let mut s=vec![sortie(vers,montant)];if reste>0{w.c.prochain+=1;w.garder()?;s.push(sortie(w.c.cle(w.c.prochain-1).proprietaire(),reste));}
            println!("TO     {}\nAMOUNT {} NVB\nFEE    {} NVB\nCHANGE {} NVB, back to this wallet",g(3)?,ecrire_montant(montant),ecrire_montant(frais),ecrire_montant(reste));app.oui("This payment cannot be cancelled.")?;
            let mut t=SignedTransaction::new(TransactionIntent{network:NETWORK.to_vec(),version:VERSION,inputs:pris.iter().map(|p|p.id).collect(),outputs:s,range_proof:vec![],fee:frais})?;let k:Vec<Cle>=pris.iter().map(|p|w.c.cle(p.cle.1)).collect();signer(&mut t,&k.iter().collect::<Vec<_>>())?;
            // time has passed since the coins were read: the user was reading the question. Nothing is recorded nor sent unless each one can be spent now.
            let vues=examiner(&c,&[&t])?.1;if let Some(s)=vues[0].1.iter().find(|s|**s!=1){return Err(format!("the chain changed meanwhile, one of these coins {}: nothing was sent, start again",match *s{3=>"is a reward that is not mature yet",4=>"is already used by another waiting payment",2=>"is not on the chain yet",_=>"no longer exists"}));}
            let mut e=w.lire_envois()?;e.push(Envoi{t:t.clone(),confirme:0,conflit:0});w.garder_envois(&e)?; // durable first
            println!("PAYMENT {}\n{}",wire::hex(&t.intent.intent_id()?),offrir(&c,&t).unwrap_or("node unreachable: the payment is saved, use `follow`"));Ok(())}
        _=>Err(USAGE.into())}
}
fn main(){if let Err(e)=run(std::env::args().collect()){eprintln!("{e}");std::process::exit(1);}}
#[cfg(test)] mod tests{use super::*;use std::{net::TcpListener,sync::{Arc,Mutex}};use novbit_bulletproofs::crypto::generate_key;
    /// A scripted node: the n-th question gets the n-th answer.
    fn faux_noeud(r:Vec<Vec<u8>>)->(Client,Arc<Mutex<usize>>){let l=TcpListener::bind("127.0.0.1:0").unwrap();let(noeud,local)=(generate_key(),generate_key());let d=std::env::temp_dir().join(format!("novbit-portefeuille-{:x}",rand::random::<u64>()));fs::create_dir(&d).unwrap();fs::write(d.join("local.key"),local.to_bytes()).unwrap();fs::write(d.join("access.txt"),format!("{} {}",l.local_addr().unwrap(),wire::hex(&noeud.verifying_key().to_bytes()))).unwrap();let c=Client::ouvrir(d.to_str().unwrap()).unwrap();let pair=wire::Peer{address:"127.0.0.1:1".parse().unwrap(),key:local.verifying_key().to_bytes()};let n=Arc::new(Mutex::new(0));let m=n.clone();
        std::thread::spawn(move||for s in l.incoming(){let(mut s,de)=(s.unwrap(),"127.0.0.1:9".parse().unwrap());let _=reseau::servir(&mut s,de,&noeud,std::slice::from_ref(&pair),false,|_,_,_|{let mut i=m.lock().unwrap();*i+=1;Ok(r[(*i-1).min(r.len()-1)].clone())});});(c,n)}
    fn tx(i:u8)->SignedTransaction{let intent=TransactionIntent{network:NETWORK.to_vec(),version:VERSION,inputs:vec![[i;32]],outputs:vec![sortie([1;32],POUSSIERE)],range_proof:vec![],fee:1};let output_ids=intent.output_ids().unwrap();SignedTransaction{intent,output_ids,signatures:vec![]}}
    fn rep(etat:u64,h:u64,tip:u8,piece:u8)->Vec<u8>{let mut v=etat.to_le_bytes().to_vec();v.extend(h.to_le_bytes());v.extend([tip;32]);v.push(piece);v}
    /// W-06: a reorganisation between two answers. The mixture (the first payment confirmed at 200 on the old chain, the second one in conflict on the new one) must never be believed.
    #[test] fn reponses_d_une_seule_chaine(){let(a,b)=(tx(1),tx(2));let(c,n)=faux_noeud(vec![rep(200,210,7,0),rep(0,211,8,0),rep(1,211,8,1),rep(0,211,8,1)]);assert_eq!(examiner(&c,&[&a,&b]).unwrap(),(211,vec![(1,vec![1]),(0,vec![1])]));assert_eq!(*n.lock().unwrap(),4);
        // same height, another tip: also a change
        let(c,_)=faux_noeud(vec![rep(200,210,7,0),rep(0,210,8,0),rep(1,210,8,1),rep(0,210,8,1)]);assert_eq!(examiner(&c,&[&a,&b]).unwrap().1[0],(1,vec![1]));
        let mut fou:Vec<Vec<u8>>=(0..20).map(|i|rep(1,200,i,1)).collect();fou.push(vec![]);let(c,n)=faux_noeud(fou);assert!(examiner(&c,&[&a,&b]).unwrap_err().contains("moves too fast"));assert_eq!(*n.lock().unwrap(),20);}
}
