//! The same tests run in HYBRIDE01 and in the older profiles; only `fab` differs (keys, amounts, proofs).
use super::*;
use novbit_bulletproofs::{block_codec_r1c11a::{encode_block,encode_transaction},money::UNIT,transaction::SignedTransaction};
use sha2::{Digest,Sha256};
use std::{fs,path::PathBuf,sync::atomic::Ordering::SeqCst};
#[cfg(feature="hybride01")] mod fab{
    use novbit_bulletproofs::{block::Block,hybride01::*,transaction::*,transaction_intent::*};
    pub type Cle=novbit_bulletproofs::hybride01::Cle;pub const FRAIS:u64=2_000_000;
    #[derive(Clone)] pub struct Coin{pub id:Id,pub v:u64}
    pub fn nouvelle()->Cle{Cle::generer().unwrap()} pub fn proprio(k:&Cle)->Id{k.proprietaire()}
    pub fn payer(k:&Cle,e:&[Coin],s:&[u64],frais:u64)->(SignedTransaction,Vec<Coin>){let mut t=SignedTransaction::new(TransactionIntent{network:NETWORK.to_vec(),version:VERSION,inputs:e.iter().map(|c|c.id).collect(),outputs:s.iter().map(|v|sortie(k.proprietaire(),*v)).collect(),range_proof:vec![],fee:frais}).unwrap();signer(&mut t,&vec![k;e.len()]).unwrap();let c=t.output_ids.iter().zip(s).map(|(i,v)|Coin{id:*i,v:*v}).collect();(t,c)}
    pub fn payer_bloc(b:&mut Block,o:Id,v:u64){recompense(b,o,v);} pub fn coin(b:&Block,v:u64)->Coin{Coin{id:b.coinbase.as_ref().unwrap().id,v}}
    pub fn autre_signature(t:&SignedTransaction)->SignedTransaction{let mut x=t.clone();x.signatures[0].signature.quantum[5]^=1;x} pub const SIGNATURE:&str="invalid hybrid signature";
}
#[cfg(not(feature="hybride01"))] mod fab{
    use novbit_bulletproofs::{block::*,crypto::*,transaction::*,transaction_intent::*};
    pub type Cle=ed25519_dalek::SigningKey;pub const FRAIS:u64=0;
    #[derive(Clone)] pub struct Coin{pub id:Id,pub v:u64,m:Scalar}
    pub fn nouvelle()->Cle{generate_key()} pub fn proprio(k:&Cle)->Id{public_key(k)}
    pub fn payer(k:&Cle,e:&[Coin],s:&[u64],frais:u64)->(SignedTransaction,Vec<Coin>){let mut reste=e.iter().fold(Scalar::ZERO,|a,c|a+c.m);let o:Vec<(u64,Scalar)>=s.iter().enumerate().map(|(i,v)|{let m=if i+1==s.len(){reste}else{random_blinding()};reste-=m;(*v,m)}).collect();
        let mut t=SignedTransaction::new(TransactionIntent{network:NETWORK.to_vec(),version:VERSION,inputs:e.iter().map(|c|c.id).collect(),outputs:o.iter().map(|x|create_output(public_key(k),x.0,&x.1).unwrap()).collect(),range_proof:prove_range(&o.iter().map(|x|(x.0,&x.1)).collect::<Vec<_>>()).unwrap(),fee:frais}).unwrap();t.sign(&vec![k;e.len()]).unwrap();let c=t.output_ids.iter().zip(&o).map(|(i,x)|Coin{id:*i,v:x.0,m:x.1}).collect();(t,c)}
    pub fn payer_bloc(b:&mut Block,o:Id,v:u64){let m=random_blinding();b.coinbase=Some(Coinbase{id:[0;32],output:create_output(o,v,&m).unwrap(),range_proof:prove_range(&[(v,&m)]).unwrap(),blinding:m.to_bytes()});}
    pub fn coin(b:&Block,v:u64)->Coin{let c=b.coinbase.as_ref().unwrap();Coin{id:c.id,v,m:Option::from(Scalar::from_canonical_bytes(c.blinding)).unwrap()}}
    pub fn autre_signature(t:&SignedTransaction)->SignedTransaction{let mut x=t.clone();x.sign(&vec![&generate_key();t.intent.inputs.len()]).unwrap();x} pub const SIGNATURE:&str="invalid signature";
}
use fab::*;
struct D(PathBuf);
/// Directories of this process: each test has its own, so its own `chain.lock`. The same name twice is an error of the tests, said at once.
static DOSSIERS:Mutex<std::collections::BTreeSet<PathBuf>>=Mutex::new(std::collections::BTreeSet::new());
/// Another process, on one single test. Nobody takes a lock while it is born. It dies with its parent: its standard input closes, whatever killed the parent.
struct Enfant(std::process::Child);
impl Enfant{fn naitre(essai:&str,env:&[(&str,String)])->Self{let _seul=chaine::NAISSANCE.write().unwrap_or_else(|x|x.into_inner());let mut c=std::process::Command::new(std::env::current_exe().unwrap());c.args(["--exact",essai]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());for(k,v) in env{c.env(k,v);}let mut e=c.spawn().unwrap();
        // Linux lets the parent go on a little BEFORE it closes the inherited copies. The first byte written by the new program proves that they are gone
        let mut o=e.stdout.take().unwrap();std::io::Read::read_exact(&mut o,&mut [0u8;1]).unwrap();thread::spawn(move||{let _=std::io::copy(&mut o,&mut std::io::sink());});Self(e)}
    fn fin(mut self)->std::process::ExitStatus{let entree=self.0.stdin.take();let s=self.0.wait().unwrap();drop(entree);s}
    fn vivant(&mut self)->bool{self.0.try_wait().unwrap().is_none()}}
impl Drop for Enfant{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
/// First line of every child.
fn suivre_le_parent(){thread::spawn(||{let mut b=[0u8;1];while matches!(std::io::Read::read(&mut std::io::stdin(),&mut b),Ok(n) if n>0){}std::process::exit(99);});}
impl D{fn new(n:&str)->Self{let p=std::env::temp_dir().join(format!("novbit-node01-{n}-{}",std::process::id()));assert!(DOSSIERS.lock().unwrap_or_else(|x|x.into_inner()).insert(p.clone()),"two tests share the directory {n}");let _=fs::remove_dir_all(&p);fs::create_dir(&p).unwrap();Self(p)}fn texte(&self)->String{self.0.to_str().unwrap().into()}fn f(&self)->PathBuf{self.0.join("chain.dat")}fn g(&self)->PathBuf{self.0.join("chain.fin")}
    /// Everything the node wrote, to replay a crash from a precise moment.
    fn photo(&self)->Vec<(PathBuf,Vec<u8>)>{fs::read_dir(&self.0).unwrap().flatten().filter(|x|x.file_name()!="chain.lock").map(|x|(x.path(),chaine::porte::lire(&x.path()).unwrap())).collect()}
    fn remettre(&self,v:&[(PathBuf,Vec<u8>)]){for x in fs::read_dir(&self.0).unwrap().flatten(){fs::remove_file(x.path()).unwrap();}for(p,o) in v{fs::write(p,o).unwrap();}}
    fn sans_photo(&self){for x in fs::read_dir(&self.0).unwrap().flatten(){if x.file_name().to_string_lossy().starts_with("state-"){fs::remove_file(x.path()).unwrap();}}}}
impl Drop for D{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
fn ouvrir(d:&D)->Noeud{Noeud::ouvrir(&d.0,Limites::default()).unwrap().0}
fn refus(d:&D)->String{Chaine::ouvrir(&d.0,base().unwrap(),now()).err().unwrap()}
/// Branch builder on a state of its own.
struct Fab{s:ConsensusState,b:Vec<Block>,k:Cle}
impl Fab{fn sur(s:&ConsensusState)->Self{Self{s:s.clone(),b:vec![],k:nouvelle()}} fn new()->Self{Self::sur(&base().unwrap())}
    fn bloc(&mut self,o:Id,tx:Vec<SignedTransaction>,plus:u64)->Block{let h=self.s.height()+1;let v=novbit_bulletproofs::money::reward(h)+tx.iter().map(|t|t.intent.fee).sum::<u64>()+plus;let mut b=Block::new(h,self.s.tip(),self.s.timestamp()+600,self.s.next_bits());b.transactions=tx;payer_bloc(&mut b,o,v);sceller(&mut b);b}
    fn push(&mut self,tx:Vec<SignedTransaction>)->Coin{let o=proprio(&self.k);let b=self.bloc(o,tx,0);let v=novbit_bulletproofs::money::reward(b.height)+b.transactions.iter().map(|t|t.intent.fee).sum::<u64>();self.s.apply_block(&b,now()).unwrap();let c=coin(&b,v);self.b.push(b);c}
    fn vides(&mut self,n:usize)->Vec<Coin>{(0..n).map(|_|self.push(vec![])).collect()}}
fn sceller(b:&mut Block){b.seal().unwrap();let mut h=b.header().unwrap();h.nonce=(0..).find(|n|{h.nonce=*n;valid_work(&h.hash(),b.bits)}).unwrap();b.nonce=h.nonce;b.hash=h.hash();}
fn pousser(n:&mut Noeud,b:&[Block]){for k in b{let h=n.chaine.etat().height();assert_eq!(n.adopter(h,vec![k.clone()]),Ok(Suite::Prolongee(1)));}}
/// 100 blocks: the first reward can be spent in the next one, the second one two blocks later.
fn prete(d:&D)->(Noeud,Fab,Vec<Coin>){let mut f=Fab::new();let c=f.vides(100);let mut n=ouvrir(d);pousser(&mut n,&f.b);(n,f,c)}
fn couper(k:&Cle,c:&Coin,n:u64)->(SignedTransaction,Vec<Coin>){let r=c.v-FRAIS;let mut s=vec![r/n;n as usize];s[0]+=r%n;payer(k,std::slice::from_ref(c),&s,FRAIS)}
fn admettre(n:&mut Noeud,t:&SignedTransaction)->Result<Id,Refus>{let c=n.chaine.confirmee(&t.intent.intent_id().unwrap());n.pool.admettre(n.chaine.etat(),t,c)}

#[test] fn relecture_exacte_et_ecriture_interrompue(){let d=D::new("queue");let(mut n,mut f,c)=prete(&d);let t=couper(&f.k,&c[0],3).0;let avant=n.chaine.etat().clone();let p0=d.photo();let l0=fs::metadata(d.f()).unwrap().len();f.push(vec![t]);pousser(&mut n,&f.b[100..]);drop(n);let n=ouvrir(&d);assert_eq!(n.chaine.etat(),&f.s);assert_eq!(n.chaine.queue_retiree,0);drop(n);
    let tout=chaine::porte::lire(&d.f()).unwrap();let(anc,neuf)=(p0.iter().find(|x|x.0==d.g()).unwrap().1.clone(),fs::read(d.g()).unwrap());let lg=tout.len() as u64;
    // killed anywhere before the acknowledgement: the unacknowledged bytes leave, whatever they are, even a complete record
    for c in [l0,l0+1,l0+40,l0+41,l0+42,(l0+lg)/2,lg-1,lg]{d.remettre(&p0);fs::write(d.f(),&tout[..c as usize]).unwrap();let mut n=ouvrir(&d);assert_eq!(n.chaine.etat(),&avant);assert_eq!(n.chaine.queue_retiree,c-l0);assert_eq!(fs::metadata(d.f()).unwrap().len(),l0);pousser(&mut n,&f.b[100..]);assert_eq!(n.chaine.etat(),&f.s);}
    // killed while writing the acknowledgement itself: one of the two slots is always whole
    for i in 0..=96{d.remettre(&p0);fs::write(d.f(),&tout).unwrap();let mut m=anc.clone();let ch:Vec<usize>=(0..96).filter(|k|anc[*k]!=neuf[*k]).collect();let deb=ch[0]/48*48;for k in 0..i.min(48){m[deb+k]=neuf[deb+k];}fs::write(d.g(),&m).unwrap();let n=ouvrir(&d);assert!(n.chaine.etat()==if i>=48{&f.s}else{&avant});}}

/// An acknowledged byte never disappears silently: refusal, file untouched, then explicit repair that keeps the removed part.
#[test] fn corruption_refusee_puis_reparation_explicite(){let d=D::new("abime");let(n,f,_)=prete(&d);drop(n);let p=d.photo();let tout=chaine::porte::lire(&d.f()).unwrap();let l=tout.len();let long=u64::from_le_bytes(tout[81..89].try_into().unwrap())as usize;let r1=80+41+long; // start of the second record
    let dernier=l-(41+encode_block(f.b.last().unwrap()).unwrap().len());
    let mut cas:Vec<(usize,u8)>=vec![(80,1),(81,1),(84,255),(88,255),(89,1),(130,1),(r1,7),(r1+1,1),(r1+8,128),(r1+60,1),(dernier+1,1),(dernier+7,1),(l-1,1)];cas.extend((0..40).map(|i|(80+i*(l-81)/40,1u8<<(i%8))));
    for(i,x) in cas{d.remettre(&p);let mut o=tout.clone();o[i]^=x;fs::write(d.f(),&o).unwrap();let m=refus(&d);assert!(m.contains("damaged chain at byte"),"{i}: {m}");assert_eq!(chaine::porte::lire(&d.f()).unwrap(),o);}
    d.remettre(&p);fs::write(d.f(),&tout[..l-1]).unwrap();assert!(refus(&d).contains("shorter than acknowledged"));assert_eq!(fs::metadata(d.f()).unwrap().len(),l as u64-1);
    d.remettre(&p);fs::remove_file(d.g()).unwrap();assert!(refus(&d).contains("chain.fin missing"));d.remettre(&p);fs::write(d.g(),[7;96]).unwrap();assert!(refus(&d).contains("chain.fin missing"));
    d.remettre(&p);let mut o=tout.clone();o[r1+60]^=1;fs::write(d.f(),&o).unwrap();assert!(refus(&d).contains(&format!("byte {r1}:")));let m=Chaine::reparer(&d.0,&base().unwrap()).unwrap();assert!(m.starts_with(&format!("kept {r1} bytes")));assert_eq!(fs::read(d.0.join("chain.removed-0")).unwrap(),&o[r1..]);let mut n=ouvrir(&d);assert_eq!(n.chaine.blocs(),1);pousser(&mut n,&f.b[1..]);assert_eq!(n.chaine.etat(),&f.s);
    drop(n);assert!(Chaine::ouvrir(&d.0,ConsensusState::experimental_reference([1;32],100_000).unwrap(),now()).is_err());let _n=ouvrir(&d);assert!(refus(&d).contains("already used"));}

/// Lengths are bounded before allocation; a hand-made journal with valid checksums but a reorganisation without more work is refused.
#[test] fn journal_forge_refuse(){let d=D::new("forge");let mut f=Fab::new();f.vides(6);let mut g=Fab::sur(&{let mut s=base().unwrap();for b in &f.b[..3]{s.apply_block(b,now()).unwrap();}s});g.vides(4);let h0=base().unwrap().height();
    let rec=|k:u8,c:&[u8]|{let l=(c.len() as u64).to_le_bytes();let mut v=vec![k];v.extend(l);v.extend(Sha256::digest([&[k][..],&l,c].concat()));v.extend(c);v};let branche=|fourche:u64,b:&[Block]|{let mut c=fourche.to_le_bytes().to_vec();c.extend((b.len() as u32).to_le_bytes());for x in b{let o=encode_block(x).unwrap();c.extend((o.len() as u32).to_le_bytes());c.extend(o);}c};
    drop(ouvrir(&d));let t=chaine::porte::lire(&d.f()).unwrap();let debut:Vec<u8>=t.iter().copied().chain(f.b.iter().flat_map(|b|rec(0,&encode_block(b).unwrap()))).collect();
    let poser=|suite:&[u8]|{let o=[&debut[..],suite].concat();fs::write(d.f(),&o).unwrap();let mut v=99u64.to_le_bytes().to_vec();v.extend((o.len() as u64).to_le_bytes());let s=Sha256::digest([b"NVBFIN01".as_slice(),&v].concat());v.extend(s);v.extend([0;48]);fs::write(d.g(),v).unwrap();};
    poser(&[]);assert_eq!(ouvrir(&d).chaine.etat(),&f.s);poser(&rec(1,&branche(h0+3,&g.b)));let n=ouvrir(&d);assert_eq!(n.chaine.etat(),&g.s);assert_eq!(n.chaine.reorganisations,1);drop(n); // control: strictly more work
    for(suite,motif) in [(rec(1,&branche(h0+3,&g.b[..3])),"without strictly more work"),(rec(1,&branche(h0+3,&g.b[..1])),"without strictly more work"),(rec(1,&branche(h0+4,&g.b)),"stored block link"),(rec(1,&branche(h0+6,&g.b)),"stored fork point"),(rec(1,&branche(h0+99,&g.b)),"stored fork point"),(rec(1,&branche(1,&g.b)),"stored fork point"),(rec(1,&branche(h0+3,&[])),"reorganisation record"),(rec(9,&[1]),"unknown record kind"),(rec(0,&[]),"length limit")]{poser(&suite);let m=refus(&d);assert!(m.contains(motif),"{motif}: {m}");}
    for(k,l) in [(0u8,u64::MAX),(1,u64::MAX),(0,3_500_000_000),(1,513*1024*1024),(2,3_500_000_000),(3,45)]{let mut v=vec![k];v.extend(l.to_le_bytes());v.extend([0;32]);poser(&v);assert!(refus(&d).contains("record length limit"));}
    let mut c=branche(h0+3,&g.b);c[12..16].copy_from_slice(&u32::MAX.to_le_bytes());poser(&rec(1,&c));assert!(refus(&d).contains("length limit"));let mut c=branche(h0+3,&g.b);c[8..12].copy_from_slice(&u32::MAX.to_le_bytes());poser(&rec(1,&c));assert!(refus(&d).contains("reorganisation record"));}

/// Every disk operation of an extension and of a reorganisation fails in turn: memory = what a restart finds, or the block is wholly there.
#[test] fn erreur_disque_a_chaque_etape(){let d=D::new("panne");let(mut n,mut f,c)=prete(&d);let mut g=Fab::sur(n.chaine.etat());g.vides(3);let t=couper(&f.k,&c[0],2).0;f.push(vec![t.clone()]);f.vides(1);let p0=d.photo();
    for(ext,ops) in [(true,4),(false,4)]{for i in 1..=ops{drop(n);d.remettre(&p0);n=ouvrir(&d);if !ext{pousser(&mut n,&f.b[100..]);}let avant=n.chaine.etat().clone();let(sommet,k,cr)=(avant.tip(),n.chaine.blocs(),n.chaine.crees());let fourche=f.b[99].height;
        n.chaine.panne().store(i,SeqCst);let r=if ext{n.adopter(fourche,vec![f.b[100].clone()])}else{n.adopter(fourche,g.b.clone())};assert!(r.unwrap_err().contains("disk write failed"),"{ext} {i}");
        assert_eq!(n.chaine.etat(),&avant);assert_eq!((n.chaine.blocs(),n.chaine.crees(),n.chaine.hash(avant.height())),(k,cr,Some(sommet)));assert!(n.arret().is_some());if !ext{assert_eq!(n.pool.len(),0);}
        // the stopped node refuses everything, even once the disk works again
        assert!(n.adopter(fourche,g.b.clone()).unwrap_err().contains("stopped"));assert!(n.repondre(1,reseau::SOMMET,&[]).is_err());assert!(n.recevoir(&[&encode_transaction(&t).unwrap()]).is_err());
        drop(n);n=ouvrir(&d);assert_eq!(n.chaine.etat(),&avant,"{ext} {i}");if ext{pousser(&mut n,&f.b[100..]);assert_eq!(n.chaine.etat(),&f.s);}else{assert_eq!(n.adopter(fourche,g.b.clone()),Ok(Suite::Reorganisee{profondeur:2,annulees:1}));assert_eq!(n.chaine.etat(),&g.s);}}}
    // control: a fifth operation does not exist
    drop(n);d.remettre(&p0);n=ouvrir(&d);n.chaine.panne().store(5,SeqCst);assert!(n.adopter(f.b[99].height,vec![f.b[100].clone()]).is_ok());}
#[test] fn journal_du_mempool_durable_et_en_panne(){let d=D::new("journal");let(mut n,f,c)=prete(&d);let(t,p)=couper(&f.k,&c[0],2);let(u,_)=couper(&f.k,&p[0],2);let o:Vec<Vec<u8>>=[&t,&u].iter().map(|t|encode_transaction(t).unwrap()).collect();assert_eq!(n.recevoir(&[&o[0],&o[1],&o[0],&[1,2]]),Ok(vec![0,0,1,3]));
    let ph=d.photo();drop(n);let(n,k,ab)=Noeud::ouvrir(&d.0,Limites::default()).unwrap();assert_eq!((k,ab,n.pool.len()),(2,0,2));drop(n); // nothing admitted is lost by a kill
    for coupe in [1usize,37,o[1].len()]{d.remettre(&ph);let q=d.0.join("mempool.dat");let m=fs::read(&q).unwrap();fs::write(&q,&m[..m.len()-coupe]).unwrap();let(n,k,ab)=Noeud::ouvrir(&d.0,Limites::default()).unwrap();assert_eq!(k,1);assert!(ab>0);assert!(n.pool.contient(&t.intent.intent_id().unwrap()));}
    for i in 1..=2{d.remettre(&ph);fs::remove_file(d.0.join("mempool.dat")).unwrap();let mut n=ouvrir(&d);n.journal.as_ref().unwrap().panne().store(i,SeqCst);assert!(n.recevoir(&[&o[0]]).is_err());assert!(n.arret().unwrap().contains("mempool journal"));}}

#[test] fn reorganisation_atomique_et_retour_des_transactions(){let d=D::new("reorg");let(mut n,mut f,c)=prete(&d);let s=n.chaine.etat().clone();let fourche=s.height();let(t,p)=couper(&f.k,&c[0],2);let u=couper(&f.k,&p[0],2).0;f.push(vec![t.clone()]);f.push(vec![u.clone()]);pousser(&mut n,&f.b[100..]);let l=fs::metadata(d.f()).unwrap().len();
    let suite=|m:usize|{let mut g=Fab::sur(&s);g.vides(m);g};assert_eq!(n.adopter(fourche,suite(2).b),Ok(Suite::Inchangee)); // equal work: first seen stays
    let mut faux=suite(3).b;faux[2].timestamp+=1;assert!(n.adopter(fourche,faux).is_err());let mut x=suite(2);let o=proprio(&nouvelle());let gonfle=x.bloc(o,vec![],UNIT);let mut faux=x.b.clone();faux.push(gonfle);assert!(n.adopter(fourche,faux).is_err());
    assert_eq!(n.chaine.etat(),&f.s);assert_eq!(fs::metadata(d.f()).unwrap().len(),l); // real work, inflated reward: refused, nothing written
    let g=suite(3);assert_eq!(n.adopter(fourche,g.b.clone()),Ok(Suite::Reorganisee{profondeur:2,annulees:2}));assert_eq!(n.chaine.etat(),&g.s);assert_eq!(n.pool.len(),2);assert!(n.pool.coherent());
    assert_eq!(miner(&mut n,proprio(&nouvelle())),Ok(2));assert_eq!(n.pool.len(),0);assert!(n.chaine.confirmee(&u.intent.intent_id().unwrap()));assert_eq!(admettre(&mut n,&t),Err(Refus::Deja));
    let fin=n.chaine.etat().clone();for h in n.chaine.hauteur_base()+1..=fin.height(){let o=n.chaine.octets(h).unwrap();assert_eq!(Some(decode_block(&o).unwrap().hash),n.chaine.hash(h));}let cr=n.chaine.crees();drop(n);let r=ouvrir(&d);assert_eq!(r.chaine.etat(),&fin);assert_eq!((r.chaine.reorganisations,r.chaine.crees()),(1,cr));}
/// Deeper than the undo receipts (20 in tests): rebuilt from a snapshot or from the base, then the same after restart and after a full replay.
#[test] fn reorganisation_profonde_et_instantanes(){let d=D::new("profonde");let mut f=Fab::new();f.vides(150);let mut n=ouvrir(&d);pousser(&mut n,&f.b);for(garde,m) in [(145usize,8usize),(100,110),(5,260)]{let mut s=base().unwrap();for h in n.chaine.hauteur_base()+1..=n.chaine.hauteur_base()+garde as u64{let o=n.chaine.octets(h).unwrap();s.apply_block(&decode_block(&o).unwrap(),now()).unwrap();}let p=n.chaine.blocs()-garde;let mut g=Fab::sur(&s);g.vides(m);
        let mut mal=g.b.clone();let b=mal.last_mut().unwrap();b.bits=0x1f00ffff;sceller(b);let av=n.chaine.etat().clone();assert!(n.adopter(s.height(),mal).is_err());assert_eq!(n.chaine.etat(),&av); // long branch, last block wrong
        assert_eq!(n.adopter(s.height(),g.b.clone()),Ok(Suite::Reorganisee{profondeur:p as u64,annulees:0}));assert_eq!(n.chaine.etat(),&g.s);let mut x=Fab::sur(&g.s);x.vides(45);pousser(&mut n,&x.b);drop(n);n=ouvrir(&d);assert_eq!(n.chaine.etat(),&x.s);
        #[cfg(feature="hybride01")] assert!(!n.chaine.prouves().is_empty());drop(n);assert_eq!(Chaine::ouvrir(&d.0,base().unwrap(),now()).unwrap().etat(),&x.s);n=ouvrir(&d);}
    // damaged, forged or foreign snapshots are ignored, never trusted
    #[cfg(feature="hybride01")]{let fin=n.chaine.etat().clone();drop(n);let v:Vec<_>=d.photo().into_iter().filter(|x|x.0.to_string_lossy().ends_with(".snp")).collect();assert_eq!(v.len(),2);for(p,o) in &v{let mut m=o.clone();let i=m.len()/2;m[i]^=1;fs::write(p,m).unwrap();}let n2=ouvrir(&d);assert_eq!(n2.chaine.etat(),&fin);drop(n2);fs::write(&v[1].0,&v[0].1).unwrap();assert_eq!(ouvrir(&d).chaine.etat(),&fin);d.sans_photo();n=ouvrir(&d);assert_eq!(n.chaine.etat(),&fin);}let _=n;}

#[test] fn mempool_regles(){let d=D::new("pool");let(mut n,f,c)=prete(&d);let k=&f.k;let(t,p)=couper(k,&c[0],3);
    assert_eq!(admettre(&mut n,&couper(k,&c[1],2).0),Err(Refus::Immature));let(enf,q)=couper(k,&p[0],2);assert_eq!(admettre(&mut n,&enf),Err(Refus::EntreeAbsente));
    assert_eq!(admettre(&mut n,&autre_signature(&t)),Err(Refus::Invalide(SIGNATURE)));let mut g=t.clone();g.signatures.clear();assert!(matches!(admettre(&mut n,&g),Err(Refus::Invalide(_))));
    let infl=payer(k,&c[..1],&[50*UNIT+1-FRAIS],FRAIS).0;assert_eq!(admettre(&mut n,&infl),Err(Refus::Invalide("monetary conservation failed")));assert_eq!((n.pool.len(),n.pool.octets()),(0,0));
    #[cfg(feature="hybride01")]{let l=encode_transaction(&payer(k,&c[..1],&[1],50*UNIT-1).0).unwrap().len() as u64;let bas=payer(k,&c[..1],&[50*UNIT-l+1],l-1).0;assert_eq!(admettre(&mut n,&bas),Err(Refus::FraisInsuffisants));let pous=payer(k,&c[..1],&[9_999,50*UNIT-9_999-FRAIS],FRAIS).0;assert_eq!(admettre(&mut n,&pous),Err(Refus::Poussiere));
        for juste in [payer(k,&c[..1],&[50*UNIT-l],l).0,payer(k,&c[..1],&[10_000,50*UNIT-10_000-FRAIS],FRAIS).0]{let mut m=Mempool::new(Limites::default());m.admettre(n.chaine.etat(),&juste,false).unwrap();}
        // policy, not consensus: a miner may still include them, and the block stays valid for everybody
        let mut x=Fab::sur(n.chaine.etat());x.push(vec![bas]);}
    admettre(&mut n,&t).unwrap();assert_eq!(admettre(&mut n,&t),Err(Refus::Deja));assert_eq!(admettre(&mut n,&couper(k,&c[0],2).0),Err(Refus::Conflit));admettre(&mut n,&enf).unwrap();let pe=payer(k,&q[..1],&[q[0].v-5*FRAIS-9],5*FRAIS+9).0;admettre(&mut n,&pe).unwrap(); // highest fee, but its parents must come first
    let ids:Vec<_>=n.pool.modele(n.chaine.etat()).iter().map(|t|t.output_ids[0]).collect();assert_eq!(ids,vec![t.output_ids[0],enf.output_ids[0],pe.output_ids[0]]);let(a,cur)=n.pool.apres(0,2);assert_eq!(a.len(),2);assert_eq!(n.pool.apres(cur,9).0,vec![pe.intent.intent_id().unwrap()]);
    let mut petit=Mempool::new(Limites{par_tx:100,..Limites::default()});assert_eq!(petit.admettre(n.chaine.etat(),&t,false),Err(Refus::TropGrande));assert!(n.pool.coherent());assert_eq!(miner(&mut n,proprio(k)),Ok(3));assert_eq!((n.pool.len(),n.pool.octets()),(0,0));assert_eq!(admettre(&mut n,&t),Err(Refus::Deja));}
#[test] fn double_depense_minee_ailleurs_retire_les_descendants(){let d=D::new("double");let(mut n,mut f,c)=prete(&d);let(t,p)=couper(&f.k,&c[0],2);let(e1,q)=couper(&f.k,&p[0],2);let e2=couper(&f.k,&q[1],1).0;for x in [&t,&e1,&e2]{admettre(&mut n,x).unwrap();}let autre=couper(&f.k,&c[0],1).0;f.push(vec![autre]);let b=f.b.last().unwrap().clone();pousser(&mut n,&[b]);assert_eq!((n.pool.len(),n.pool.octets()),(0,0));assert!(n.pool.coherent());assert_eq!(n.chaine.etat(),&f.s);}
/// Point 4 of the review: after a reorganisation the pool never exceeds its limits, in number or in bytes.
#[test] fn saturation_et_reorganisation_respectent_les_limites(){for par_octets in [false,true]{let d=D::new(if par_octets{"satur-o"}else{"satur-n"});let(mut n,mut f,c)=prete(&d);let k=nouvelle();let _=&k;let s=n.chaine.etat().clone();let(t,p)=couper(&f.k,&c[0],20);f.push(vec![t.clone()]);pousser(&mut n,&f.b[100..]);
    let enfants:Vec<SignedTransaction>=p.iter().map(|x|couper(&f.k,x,2).0).collect();let taille=encode_transaction(&enfants[0]).unwrap().len();let lim=if par_octets{Limites{octets:taille*6+taille/2,..Limites::default()}}else{Limites{nombre:6,..Limites::default()}};
    f.push(enfants[..10].to_vec());pousser(&mut n,&f.b[101..]);n.pool=Mempool::new(lim);for x in &enfants[10..16]{admettre(&mut n,x).unwrap();}assert_eq!(n.pool.len(),6);assert_eq!(admettre(&mut n,&enfants[16]),Err(Refus::Pleine));
    let mut g=Fab::sur(&s);g.vides(3);assert_eq!(n.adopter(s.height(),g.b.clone()),Ok(Suite::Reorganisee{profondeur:2,annulees:11}));assert!(n.pool.coherent(),"limits after the reorganisation");assert!(n.pool.contient(&t.intent.intent_id().unwrap()));assert!(n.pool.len()<=6&&n.pool.len()>=3,"{}",n.pool.len());
    let m=n.pool.modele(n.chaine.etat()).len();assert_eq!(m,n.pool.len());assert_eq!(miner(&mut n,proprio(&k)),Ok(m));}}
/// Full pool: a better payer replaces the worst childless entries, never its own parent; an equal payer is refused.
#[cfg(feature="hybride01")] #[test] fn eviction_par_frais(){let d=D::new("evict");let(mut n,mut f,c)=prete(&d);let(t,p)=couper(&f.k,&c[0],10);f.push(vec![t]);pousser(&mut n,&f.b[100..]);n.pool=Mempool::new(Limites{nombre:4,..Limites::default()});let tx=|x:&Coin,g:u64|payer(&f.k,std::slice::from_ref(x),&[x.v-g],g);
    let v:Vec<_>=(0..4).map(|i|tx(&p[i],10_000+i as u64*1_000)).collect();for x in &v{admettre(&mut n,&x.0).unwrap();}let(id0,id1)=(v[0].0.intent.intent_id().unwrap(),v[1].0.intent.intent_id().unwrap());assert_eq!(admettre(&mut n,&tx(&p[5],10_000).0),Err(Refus::Pleine));
    let enf=tx(&v[0].1[0],50_000).0;admettre(&mut n,&enf).unwrap();assert!(n.pool.contient(&id0)&&!n.pool.contient(&id1)); // the parent stays, the next worst leaves
    let mut mal=tx(&p[6],90_000).0;mal=autre_signature(&mal);assert!(matches!(admettre(&mut n,&mal),Err(Refus::Invalide(_))));assert_eq!(n.pool.len(),4);assert!(n.pool.coherent());} // a false signature evicts nobody
#[test] fn budget_du_modele(){let d=D::new("budget");let(mut n,_f,_c)=prete(&d);let k=&_f.k;let(t,p)=couper(k,&_c[0],64);admettre(&mut n,&t).unwrap();miner(&mut n,proprio(k)).unwrap();
    #[cfg(feature="preuves_agregees")]{for q in &p[..33]{let t=couper(k,q,64).0;admettre(&mut n,&t).unwrap();}assert_eq!(miner(&mut n,proprio(k)),Ok(31));assert_eq!(miner(&mut n,proprio(k)),Ok(2));} // 2 + 31*128 = 3970; one more would exceed 4 096
    #[cfg(not(feature="preuves_agregees"))]{for q in &p{let t=couper(k,q,1).0;admettre(&mut n,&t).unwrap();}assert_eq!(miner(&mut n,proprio(k)),Ok(64));}}
#[test] fn codec_transaction(){let d=D::new("codec");let(_n,f,c)=prete(&d);let t=couper(&f.k,&c[0],3).0;let o=encode_transaction(&t).unwrap();let u=decode_transaction(&o).unwrap();assert_eq!((encode_transaction(&u).unwrap(),u.intent,u.output_ids),(o.clone(),t.intent,t.output_ids));for i in 0..o.len(){assert!(decode_transaction(&o[..i]).is_err());}let mut x=o;x.push(0);assert!(decode_transaction(&x).is_err());}
#[test] fn plages_bornees_et_liees(){let d=D::new("plages");let(mut n,f,c)=prete(&d);let h0=n.chaine.hauteur_base();let dem=|h:u64,k:u32,a:&[u8]|{let mut q=h.to_le_bytes().to_vec();q.extend(k.to_le_bytes());q.extend(a);q};
    let r=n.repondre(1,reseau::PLAGE,&dem(h0+1,1000,&base().unwrap().tip())).unwrap();assert_eq!(lots(&r).unwrap().len(),100);let r=n.repondre(1,reseau::PLAGE,&dem(h0+4,2,&f.b[2].hash)).unwrap();assert_eq!(lots(&r).unwrap().iter().map(|o|decode_block(o).unwrap().hash).collect::<Vec<_>>(),vec![f.b[3].hash,f.b[4].hash]);
    for q in [dem(h0+4,2,&[9;32]),dem(0,2,&[9;32]),dem(u64::MAX,2,&[9;32]),dem(h0+101,5,&f.b[99].hash)]{assert!(n.repondre(1,reseau::PLAGE,&q).unwrap().is_empty());}
    assert!(n.repondre(1,9,&[]).is_err());let rep=n.reperes();assert_eq!(rep[..32],f.s.tip());assert_eq!(rep[rep.len()-32..],base().unwrap().tip());assert!(rep.len()<=4096);assert_eq!(n.repondre(1,reseau::FOURCHE,&rep).unwrap(),(h0+100).to_le_bytes());assert!(n.repondre(1,reseau::FOURCHE,&[7;64]).is_err());
    let t=couper(&f.k,&c[0],2).0;admettre(&mut n,&t).unwrap();let i=t.intent.intent_id().unwrap();assert_eq!(n.repondre(1,reseau::ANNONCE,&[&i[..],&[5;32]].concat()),Ok(vec![0,1]));miner(&mut n,proprio(&f.k)).unwrap();assert_eq!(n.repondre(1,reseau::ANNONCE,&i),Ok(vec![0]));assert!(n.repondre(1,reseau::ANNONCE,&vec![0;32*1001]).is_err());}

/// Two real nodes over TCP. The receiver first refuses for lack of room, then restarts: the transaction still arrives, without any new submission.
#[test] fn relais_repete_jusqu_a_reception(){let(da,db)=(D::new("relais-a"),D::new("relais-b"));let(mut a,f,c)=prete(&da);let mut b=ouvrir(&db);pousser(&mut b,&f.b);let t=couper(&f.k,&c[0],2).0;assert_eq!(a.recevoir(&[&encode_transaction(&t).unwrap()]),Ok(vec![0]));b.pool=Mempool::new(Limites{nombre:0,..Limites::default()});
    let(ka,kb)=(generate_key(),generate_key());let(la,lb)=(TcpListener::bind("127.0.0.1:0").unwrap(),TcpListener::bind("127.0.0.1:0").unwrap());let ad=|l:&TcpListener|match l.local_addr().unwrap(){std::net::SocketAddr::V4(x)=>x,_=>unreachable!()};let(pa,pb)=(Peer{address:ad(&la),key:ka.verifying_key().to_bytes()},Peer{address:ad(&lb),key:kb.verifying_key().to_bytes()});
    let cadre=|n:Noeud,k:&SigningKey,p:&Peer,i:u64|Arc::new(Cadre{branche:Mutex::new(()),photographe:Mutex::new(()),laboratoire:true,#[cfg(feature="hybride01")] local:None,ouvert:None,n:Mutex::new(n),cle:k.clone(),pairs:vec![p.clone()],instance:i,stop:AtomicBool::new(false),c:Compteurs::default()});let(xa,xb)=(cadre(a,&ka,&pb,1),cadre(b,&kb,&pa,2));
    let go=|x:&Arc<Cadre>,l:TcpListener|{let x=x.clone();thread::spawn(move||boucle(&x,vec![(l,false)],60,None))};let(ta,tb)=(go(&xa,la),go(&xb,lb));thread::sleep(Duration::from_secs(3));assert_eq!(xb.n.lock().unwrap().pool.len(),0);assert!(xb.c.recues.load(Relaxed)>=1);
    xb.n.lock().unwrap().pool=Mempool::new(Limites::default());let t0=Instant::now();while xb.n.lock().unwrap().pool.len()==0{assert!(t0.elapsed()<Duration::from_secs(30),"never relayed again");thread::sleep(Duration::from_millis(100));}
    for x in [&xa,&xb]{x.stop.store(true,Relaxed);}ta.join().unwrap().unwrap();tb.join().unwrap().unwrap();}
/// The whole service, not only the call, stops on a disk error.
#[test] fn le_service_s_arrete_sur_erreur_disque(){let d=D::new("service");let(n,f,_)=prete(&d);n.chaine.panne().store(1,SeqCst);let k=generate_key();let x=Arc::new(Cadre{branche:Mutex::new(()),photographe:Mutex::new(()),laboratoire:true,#[cfg(feature="hybride01")] local:None,ouvert:None,n:Mutex::new(n),cle:k,pairs:vec![],instance:1,stop:AtomicBool::new(false),c:Compteurs::default()});let t=Instant::now();let r=boucle(&x,vec![(TcpListener::bind("127.0.0.1:0").unwrap(),false)],60,Some((proprio(&f.k),0,1)));assert!(r.unwrap_err().starts_with("DISK"));assert!(t.elapsed()<Duration::from_secs(10));drop(x);assert_eq!(ouvrir(&d).chaine.etat(),&f.s);}
#[cfg(feature="hybride01")] #[path="essais_lab4.rs"] mod lab4;
#[cfg(feature="hybride01")] #[path="essais_lab5.rs"] mod lab5;
#[cfg(feature="hybride01")] #[path="essais_lab6.rs"] mod lab6;
/// The two ways of the service, in one call: extension, or a branch through partir, ajouter, recopier, basculer.
impl Noeud{pub fn adopter(&mut self,fourche:u64,b:Vec<Block>)->R<Suite>{if b.is_empty(){return Ok(Suite::Inchangee);}if fourche==self.chaine.etat().height(){let r=self.prolonger(fourche,b);self.chaine.deposer_photo();return r;}
    let mut c=self.chaine.controle(fourche,now())?;c.avancer(&b.iter().map(|b|b.header().map_err(err)).collect::<R<Vec<_>>>()?,now())?;if c.travail<=self.chaine.travail(){return Ok(Suite::Inchangee);}
    let mut v=self.chaine.partir(fourche)?.ouvrir(now())?;for k in &b{v.ajouter(k,now())?;}self.installer(v)}
    pub fn installer(&mut self,mut v:chaine::Branche)->R<Suite>{v.finir();if !self.chaine.gagne(&v)?{return Ok(Suite::Inchangee);}while !self.chaine.recopier(&mut v)?{}let(p,f)=self.chaine.remplaces(v.fourche());v.relire_annulees(p,&f)?;if let Err(e)=noter_retour(&mut self.journal,&mut self.retour,v.annulees()){self.panne=Some(e.clone());return Err(e);}let r=self.basculer(&mut v);if r.is_ok(){self.chaine.deposer_photo();}r}}
