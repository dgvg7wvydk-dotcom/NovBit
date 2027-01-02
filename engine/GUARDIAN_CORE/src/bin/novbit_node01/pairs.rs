//! Open network, FIRST VERSION: who we call, whom we answer, and how much. Still limited to loopback/RFC1918: no public launch.
//! Sybil: many identities cost nothing, so nothing here counts identities. Diversity is counted by address GROUP (/16), and work decides the chain.
//! Isolation: outgoing calls go to distinct groups, chosen here and never by the caller, and one single informant names at most half of them;
//! verified peers survive a restart, two connections are never renewed, the others are; untested addresses are tried regularly.
//! Shared address (router, company, operator): a fault excludes the KEY that made it. The address only loses tokens, for a few seconds.
use std::{collections::HashMap,fs,io::Write as _,net::{IpAddr,Ipv4Addr,SocketAddrV4},path::PathBuf,time::{Duration,Instant}};
use rand::{rngs::OsRng,seq::SliceRandom,Rng};
use super::{wire::{self,Peer},R};
pub const SORTANTS:usize=8;const MAX_FICHES:usize=4096;const PAR_GROUPE:usize=32;const PAR_SOURCE:usize=128;pub const MAX_PARTAGE:usize=64;pub const FICHE:usize=4+2+32;
pub const PAR_IP:usize=8;const PAR_GROUPE_ENTRANT:usize=16;pub const ANCRES:usize=2;const MAX_CLES:usize=8192;const DEBIT:f64=60.0;const RESERVE:f64=600.0;const SEUIL:u32=100;const EXCLUSION:Duration=Duration::from_secs(600);const MAX_IP:usize=8192;
pub fn groupe(a:&Ipv4Addr)->[u8;2]{let o=a.octets();[o[0],o[1]]}
const INCONNUE:[u8;2]=[255,255];
#[derive(Clone)] struct Fiche{pair:Peer,source:[u8;2],verifie:bool,echecs:u32}
struct Ip{sessions:usize,jetons:f64,vu:Instant}
struct Conduite{fautes:u32,exclu:Option<Instant>}
fn en_cours(t:&Instant)->bool{t.elapsed()<EXCLUSION}
pub struct Carnet{moi:[u8;32],fichier:PathBuf,fiches:HashMap<[u8;32],Fiche>,ancres:Vec<[u8;32]>,ips:HashMap<IpAddr,Ip>,cles:HashMap<[u8;32],Conduite>}
impl Carnet{
    /// Pinned peers first; then the peers VERIFIED by this node before its last stop.
    pub fn ouvrir(fichier:PathBuf,moi:[u8;32],fixes:&[Peer])->Self{let mut c=Self{moi,fichier,fiches:HashMap::new(),ancres:vec![],ips:HashMap::new(),cles:HashMap::new()};for p in fixes{if p.address.port()>1{c.fiches.insert(p.key,Fiche{pair:p.clone(),source:[0;2],verifie:true,echecs:0});}}
        // address, key, group of the informant: a restart must not turn hearsay from one source into independent knowledge
        if let Ok(t)=fs::read_to_string(&c.fichier){for l in t.lines().take(MAX_FICHES){let m:Vec<&str>=l.split_whitespace().collect();if m.len()<2{continue;}if let Ok(v)=wire::peers(&format!("{} {}",m[0],m[1]),moi){for p in v{
            // file of LAB3 or LAB4, without informant: all these peers count as named by one and the same unknown source
            let g=m.get(2).and_then(|x|x.split_once('.')).and_then(|(a,b)|Some([a.parse().ok()?,b.parse().ok()?])).unwrap_or(INCONNUE);let k=p.key;
            if c.ajouter(p,&SocketAddrV4::new(Ipv4Addr::new(g[0],g[1],0,1),1)){c.fiches.get_mut(&k).unwrap().verifie=true;if c.ancres.len()<ANCRES{c.ancres.push(k);}}}}}}c}
    /// The peers called now come first: the first two are called first after a restart, so that a restart is not an occasion to surround this node.
    pub fn garder(&self,actifs:&[Peer])->R<()>{let mut t=String::new();let mut v:Vec<&Fiche>=self.fiches.values().filter(|f|f.verifie).collect();v.sort_by_key(|f|actifs.iter().position(|a|a.key==f.pair.key).unwrap_or(usize::MAX));for f in v{t+=&format!("{} {} {}.{}\n",f.pair.address,wire::hex(&f.pair.key),f.source[0],f.source[1]);}let p=self.fichier.with_extension("tmp");let mut f=fs::File::create(&p).map_err(wire::err)?;f.write_all(t.as_bytes()).map_err(wire::err)?;f.sync_all().map_err(wire::err)?;drop(f);fs::rename(&p,&self.fichier).map_err(wire::err)}
    pub fn len(&self)->usize{self.fiches.len()}
    pub fn verifies(&self)->usize{self.fiches.values().filter(|f|f.verifie).count()}
    /// `source`: who told us. One source, or one target group, can never fill the book. A known key never changes address by hearsay.
    pub fn ajouter(&mut self,p:Peer,source:&SocketAddrV4)->bool{
        if p.key==self.moi||p.address.port()<2||!wire::allowed_ip(*p.address.ip())||wire::valida_key(&p.key).is_err()||self.fiches.contains_key(&p.key){return false;}
        let(g,s)=(groupe(p.address.ip()),groupe(source.ip()));if self.fiches.values().filter(|f|groupe(f.pair.address.ip())==g).count()>=PAR_GROUPE||self.fiches.values().filter(|f|f.source==s).count()>=PAR_SOURCE||self.fiches.values().any(|f|f.pair.address==p.address){return false;}
        if self.fiches.len()>=MAX_FICHES{let v:Vec<[u8;32]>=self.fiches.iter().filter(|f|!f.1.verifie).map(|f|*f.0).collect();match v.choose(&mut OsRng){Some(k)=>{self.fiches.remove(k);}None=>return false}}
        self.fiches.insert(p.key,Fiche{pair:p,source:s,verifie:false,echecs:0});true}
    /// Next peer to call: a group not yet called; three times out of four a verified one if there is one. As long as another choice exists,
    /// one informant (its group) does not name more than half of the peers called.
    pub fn choisir(&self,actifs:&[Peer])->Option<Peer>{let pris:Vec<[u8;2]>=actifs.iter().map(|p|groupe(p.address.ip())).collect();let libre=|f:&&Fiche|!pris.contains(&groupe(f.pair.address.ip()))&&!actifs.iter().any(|p|p.key==f.pair.key)&&!self.exclue(&f.pair.key);
        if let Some(f)=self.ancres.iter().filter_map(|k|self.fiches.get(k)).find(libre){return Some(f.pair.clone());}
        let mut sources:HashMap<[u8;2],usize>=HashMap::new();for f in actifs.iter().filter_map(|p|self.fiches.get(&p.key)){*sources.entry(f.source).or_default()+=1;}let v:Vec<&Fiche>=self.fiches.values().filter(libre).collect();
        let(a,b):(Vec<&Fiche>,Vec<&Fiche>)=v.into_iter().partition(|f|sources.get(&f.source).is_none_or(|n|*n<SORTANTS/2));
        for v in [a,b]{let(x,y):(Vec<&Fiche>,Vec<&Fiche>)=v.into_iter().partition(|f|f.verifie);let(p,q)=if OsRng.gen_ratio(3,4){(x,y)}else{(y,x)};if let Some(f)=p.choose(&mut OsRng).or(q.choose(&mut OsRng)){return Some(f.pair.clone());}}None}
    /// An address nobody has tried yet, to test beside the normal calls: the book renews itself even when every place is taken.
    pub fn a_essayer(&self,actifs:&[Peer])->Option<Peer>{let v:Vec<&Fiche>=self.fiches.values().filter(|f|!f.verifie&&!actifs.iter().any(|p|p.key==f.pair.key)&&!self.exclue(&f.pair.key)).collect();v.choose(&mut OsRng).map(|f|f.pair.clone())}
    /// Reasons to fear that all our peers belong to one operator. `muet`: seconds without any answer. `retard`: age of the last block, real clock only.
    pub fn isolement(&self,actifs:&[Peer],muet:u64,retard:u64)->Option<&'static str>{if muet>60{return Some("no peer answers");}if retard>7_200{return Some("no new block for two hours");}
        let g:std::collections::HashSet<_>=actifs.iter().map(|p|groupe(p.address.ip())).collect();if g.len()<3&&self.fiches.len()>=3{return Some("fewer than three address groups");}
        let mut n:HashMap<[u8;2],usize>=HashMap::new();for f in actifs.iter().filter_map(|p|self.fiches.get(&p.key)){*n.entry(f.source).or_default()+=1;}if actifs.len()>=4&&n.values().any(|k|*k==actifs.len()){return Some("one single source named every peer");}None}
    pub fn reussi(&mut self,k:&[u8;32]){if let Some(f)=self.fiches.get_mut(k){f.verifie=true;f.echecs=0;}}
    pub fn echoue(&mut self,k:&[u8;32],fixe:bool){let oter=self.fiches.get_mut(k).is_some_and(|f|{f.echecs+=1;f.echecs>=if f.verifie{20}else{3}});if oter&&!fixe{self.fiches.remove(k);}}
    /// Verified peers only: we never repeat hearsay.
    pub fn partager(&self)->Vec<u8>{let mut v:Vec<&Fiche>=self.fiches.values().filter(|f|f.verifie).collect();v.shuffle(&mut OsRng);v.iter().take(MAX_PARTAGE).flat_map(|f|ecrire(&f.pair)).collect()}
    fn ip(&mut self,a:IpAddr)->&mut Ip{if self.ips.len()>=MAX_IP&&!self.ips.contains_key(&a){self.ips.retain(|_,i|i.sessions>0||i.jetons+i.vu.elapsed().as_secs_f64()*DEBIT<RESERVE);}self.ips.entry(a).or_insert_with(||Ip{sessions:0,jetons:RESERVE,vu:Instant::now()})}
    /// Before reading a single byte. False: closed at once.
    pub fn entrer(&mut self,a:IpAddr)->bool{if self.ips.len()>=2*MAX_IP&&!self.ips.contains_key(&a){return false;}let g=|x:&IpAddr|match x{IpAddr::V4(x)=>groupe(x),_=>[0;2]};if self.ips.iter().filter(|x|g(x.0)==g(&a)).map(|x|x.1.sessions).sum::<usize>()>=PAR_GROUPE_ENTRANT{return false;}
        let i=self.ip(a);i.jetons=(i.jetons+i.vu.elapsed().as_secs_f64()*DEBIT).min(RESERVE);i.vu=Instant::now();if i.sessions>=PAR_IP||i.jetons<1.0{return false;}i.sessions+=1;i.jetons-=1.0;true}
    pub fn sortir(&mut self,a:IpAddr){if let Some(i)=self.ips.get_mut(&a){i.sessions=i.sessions.saturating_sub(1);}}
    /// Address of a peer this node has already reached: the last places are kept for them.
    pub fn connue(&self,a:IpAddr)->bool{self.fiches.values().any(|f|f.verifie&&IpAddr::V4(*f.pair.address.ip())==a)}
    /// Bytes served cost tokens too: 4 MiB = 64 requests. Never more than ten seconds of waiting: the address may be shared.
    pub fn servi(&mut self,a:IpAddr,octets:usize){self.peser(a,octets as f64/65536.0);}
    fn peser(&mut self,a:IpAddr,n:f64){let i=self.ip(a);i.jetons=(i.jetons-n).max(-RESERVE);}
    pub fn exclue(&self,k:&[u8;32])->bool{self.cles.get(k).is_some_and(|c|c.exclu.as_ref().is_some_and(en_cours))}
    /// Only for what an honest program never sends, signed by this key. A refusal by policy (fee, conflict, unknown parent) is not a fault.
    pub fn faute(&mut self,a:IpAddr,k:&[u8;32],points:u32)->bool{self.peser(a,2.0*points as f64);if self.cles.len()>=MAX_CLES&&!self.cles.contains_key(k){self.cles.retain(|_,c|c.exclu.as_ref().is_some_and(en_cours));if self.cles.len()>=MAX_CLES{return false;}}
        let c=self.cles.entry(*k).or_insert(Conduite{fautes:0,exclu:None});if c.exclu.as_ref().is_some_and(|t|!en_cours(t)){*c=Conduite{fautes:0,exclu:None};}c.fautes+=points;if c.fautes>=SEUIL&&c.exclu.is_none(){c.exclu=Some(Instant::now());return true;}false}
    pub fn exclus(&self)->usize{self.cles.values().filter(|c|c.exclu.as_ref().is_some_and(en_cours)).count()}
}
pub fn ecrire(p:&Peer)->[u8;FICHE]{let mut b=[0;FICHE];b[..4].copy_from_slice(&p.address.ip().octets());b[4..6].copy_from_slice(&p.address.port().to_le_bytes());b[6..].copy_from_slice(&p.key);b}
pub fn lire(b:&[u8])->Option<Peer>{if b.len()!=FICHE{return None;}Some(Peer{address:SocketAddrV4::new(Ipv4Addr::new(b[0],b[1],b[2],b[3]),u16::from_le_bytes([b[4],b[5]])),key:b[6..].try_into().ok()?})}
#[cfg(test)] mod tests{use super::*;use novbit_bulletproofs::crypto::generate_key;
    fn p(a:u8,b:u8,c:u8)->Peer{Peer{address:SocketAddrV4::new(Ipv4Addr::new(10,a,b,c),7000),key:generate_key().verifying_key().to_bytes()}} fn carnet()->Carnet{Carnet::ouvrir(std::env::temp_dir().join(format!("novbit-carnet-{:x}",OsRng.gen::<u64>())),[1;32],&[])}
    /// One attacker with thousands of identities, in one /16 or as one source, cannot take the book nor two outgoing calls.
    #[test] fn sybil_un_groupe_ne_prend_pas_le_carnet(){let mut c=carnet();for i in 0..40{let h=p(i,1,1);let k=h.key;assert!(c.ajouter(h.clone(),&h.address));c.reussi(&k);}let src=p(200,0,1).address;let mut n=0;for i in 0..3000u32{n+=c.ajouter(p(200,(i/250) as u8,(i%250) as u8),&src) as usize;}assert_eq!(n,PAR_GROUPE);let mut m=0;for i in 0..3000u32{m+=c.ajouter(p(41+(i%150) as u8,(i/250) as u8,(i%250) as u8),&src) as usize;}assert_eq!(n+m,PAR_SOURCE);assert_eq!(c.fiches.values().filter(|f|f.source==groupe(src.ip())).count(),PAR_SOURCE);
        let mut mechants=0;for _ in 0..2000{let mut a:Vec<Peer>=vec![];while a.len()<SORTANTS{a.push(c.choisir(&a).unwrap());}let g:std::collections::HashSet<_>=a.iter().map(|x|groupe(x.address.ip())).collect();assert_eq!(g.len(),SORTANTS);if a.iter().all(|x|x.address.ip().octets()[1]>=40){mechants+=1;}}assert_eq!(mechants,0);}
    #[test] fn limites_par_adresse(){let mut c=carnet();let a:IpAddr="10.0.0.9".parse().unwrap();for _ in 0..PAR_IP{assert!(c.entrer(a));}assert!(!c.entrer(a));c.sortir(a);assert!(c.entrer(a));let b:IpAddr="10.0.0.8".parse().unwrap();let mut n=0;for _ in 0..5000{if c.entrer(b){n+=1;c.sortir(b);}}assert!((600..700).contains(&n),"{n}");let d:IpAddr="10.0.0.7".parse().unwrap();c.servi(d,64*1024*1024);assert!(!c.entrer(d));let(m,h)=([8;32],[9;32]);for i in 0..9{assert!(!c.faute(b,&m,10),"{i}");}assert!(c.faute(b,&m,10));assert_eq!(c.exclus(),1);assert!(c.exclue(&m)&&!c.exclue(&h));
        // R-06: the address of the faulty key is slowed down, never shut for long: its honest neighbour gets in within seconds
        c.ips.get_mut(&b).unwrap().vu=Instant::now()-Duration::from_secs(21);assert!(c.entrer(b));for i in 0..100u8{c.faute(d,&[i.max(1);32],100);}c.ips.get_mut(&d).unwrap().vu=Instant::now()-Duration::from_secs(11);assert!(c.entrer(d));for i in 0..40_000u32{c.entrer(IpAddr::V4(Ipv4Addr::from(0x0b00_0000+i)));}assert!(c.ips.len()<=2*MAX_IP);}
    #[test] fn carnet_durable_et_formes_refusees(){let mut c=carnet();let(a,b)=(p(1,1,1),p(2,1,1));for x in [&a,&b]{assert!(c.ajouter(x.clone(),&x.address));}assert!(!c.ajouter(a.clone(),&a.address));let mut z=a.clone();z.address=p(3,3,3).address;assert!(!c.ajouter(z,&b.address));assert!(!c.ajouter(Peer{address:"8.8.8.8:7000".parse().unwrap(),..p(1,2,3)},&b.address));assert!(!c.ajouter(Peer{key:[0;32],..p(1,2,3)},&b.address));c.reussi(&a.key);c.garder(&[]).unwrap();let d=Carnet::ouvrir(c.fichier.clone(),[1;32],&[]);assert_eq!((d.len(),d.verifies()),(1,1));for _ in 0..3{c.echoue(&b.key,false);}assert_eq!(c.len(),1);let e=ecrire(&a);let l=lire(&e).unwrap();assert!(l.address==a.address&&l.key==a.key);let _=std::fs::remove_file(&c.fichier);}
    /// R-04. The clock of the exclusion is moved, not the rule.
    #[test] fn r04_exclusion_expiree(){let mut c=carnet();let h=p(1,1,1);assert!(c.ajouter(h.clone(),&h.address));let a=IpAddr::V4(*h.address.ip());assert!(c.faute(a,&h.key,100));assert!(c.choisir(&[]).is_none());c.cles.get_mut(&h.key).unwrap().exclu=Some(Instant::now()-Duration::from_secs(601));assert!(c.choisir(&[]).is_some());assert_eq!(c.exclus(),0);assert!(!c.faute(a,&h.key,50));assert!(c.choisir(&[]).is_some());}
    #[test] fn r03_une_source_ne_remplit_pas_les_appels(){let mut c=carnet();for i in 0..8{let h=p(i,1,1);assert!(c.ajouter(h.clone(),&h.address));c.reussi(&h.key);}let src=p(200,0,1).address;for i in 0..200u8{let h=p(20+i/2,i,1);if c.ajouter(h.clone(),&src){c.reussi(&h.key);}}
        let mut pire=0;for _ in 0..500{let mut a:Vec<Peer>=vec![];while a.len()<SORTANTS{a.push(c.choisir(&a).unwrap());}pire=pire.max(a.iter().filter(|x|x.address.ip().octets()[1]>=20).count());}assert!(pire<=SORTANTS/2,"{pire}");
        // a small network with a single informant still works, but the node says so
        let mut c=carnet();let mut a=vec![];for i in 0..8{let h=p(i,1,1);c.ajouter(h.clone(),&src);c.reussi(&h.key);}while a.len()<SORTANTS{a.push(c.choisir(&a).unwrap());}assert_eq!(c.isolement(&a,0,0),Some("one single source named every peer"));}
    #[test] fn r03_ancres_essais_et_alertes(){let mut c=carnet();let v:Vec<Peer>=(0..9).map(|i|p(i,1,1)).collect();for h in &v{assert!(c.ajouter(h.clone(),&h.address));}for h in &v[..8]{c.reussi(&h.key);}for _ in 0..20{assert!(c.a_essayer(&[]).unwrap().key==v[8].key);}
        c.garder(&[v[5].clone(),v[3].clone()]).unwrap();for _ in 0..20{let d=Carnet::ouvrir(c.fichier.clone(),[1;32],&[]);let x=d.choisir(&[]).unwrap();let y=d.choisir(&[x.clone()]).unwrap();assert!(x.key==v[5].key&&y.key==v[3].key);}
        let a=&v[..4];assert_eq!(c.isolement(a,0,0),None);assert_eq!(c.isolement(a,61,0),Some("no peer answers"));assert_eq!(c.isolement(a,0,7_201),Some("no new block for two hours"));assert_eq!(c.isolement(&v[..2],0,0),Some("fewer than three address groups"));let _=std::fs::remove_file(&c.fichier);}
    #[test] fn un_groupe_ne_prend_pas_toutes_les_places(){let mut c=carnet();let mut n=0;for i in 0..200u32{n+=c.entrer(IpAddr::V4(Ipv4Addr::new(10,9,(i%50) as u8,1))) as usize;}assert_eq!(n,PAR_GROUPE_ENTRANT);assert!(c.entrer("10.8.0.1".parse().unwrap()));}
    /// R-16: the limit per informant survives any number of restarts, and a former file without informants is not trusted more.
    #[test] fn r16_provenance_apres_redemarrage(){let mut c=carnet();for i in 0..8{let h=p(i,1,1);assert!(c.ajouter(h.clone(),&h.address));c.reussi(&h.key);}let src=p(200,0,1).address;for i in 0..100u8{let h=p(20+i,i,1);if c.ajouter(h.clone(),&src){c.reussi(&h.key);}}
        let mechants=|d:&Carnet|{let mut a:Vec<Peer>=vec![];while a.len()<SORTANTS{a.push(d.choisir(&a).unwrap());}a.iter().filter(|x|x.address.ip().octets()[1]>=20).count()};
        for tour in 0..60{let avant:HashMap<[u8;32],[u8;2]>=c.fiches.iter().map(|(k,f)|(*k,f.source)).collect();c.garder(&[]).unwrap();let d=Carnet::ouvrir(c.fichier.clone(),[1;32],&[]);assert_eq!(d.fiches.iter().map(|(k,f)|(*k,f.source)).collect::<HashMap<_,_>>(),avant);assert!(mechants(&d)<=SORTANTS/2,"{tour}");c=d;}
        let t:String=std::fs::read_to_string(&c.fichier).unwrap().lines().map(|l|l.rsplit_once(' ').unwrap().0.to_string()+"\n").collect();std::fs::write(&c.fichier,t).unwrap();let d=Carnet::ouvrir(c.fichier.clone(),[1;32],&[]);assert_eq!(d.fiches.len(),c.fiches.len());let mut a:Vec<Peer>=vec![];while a.len()<SORTANTS{a.push(d.choisir(&a).unwrap());}assert_eq!(d.isolement(&a,0,0),Some("one single source named every peer"));let _=std::fs::remove_file(&c.fichier);}
}
