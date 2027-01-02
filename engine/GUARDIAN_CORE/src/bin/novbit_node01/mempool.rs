//! Transactions admitted but not mined. Policy only: `apply_block` remains the sole judge of a block.
//! First seen wins: a second transaction spending the same input is refused. No replacement in this version.
//! M-11: a minimum fee per byte and a minimum amount per output, so that filling memory or the state costs money.
use std::collections::{BTreeMap,BTreeSet,HashMap,HashSet};
use novbit_bulletproofs::{block::{Block,MAX_TRANSACTIONS},block_codec_r1c11a::{decode_transaction,encode_transaction},consensus::ConsensusState,money::is_mature,
    transaction::SignedTransaction,transaction_intent::{Id,IntentOutput}};

#[derive(Clone,Copy,Debug)] pub struct Limites{pub nombre:usize,pub octets:usize,pub par_tx:usize,pub frais_par_octet:u64,pub poussiere:u64}
impl Default for Limites{fn default()->Self{let h=cfg!(feature="hybride01");Self{nombre:20_000,octets:if h{128*1024*1024}else{64*1024*1024},par_tx:if h{400*1024}else{64*1024},frais_par_octet:h as u64,poussiere:if h{10_000}else{0}}}}
#[derive(Debug,PartialEq,Eq,Clone,Copy)]
pub enum Refus{Deja,Pleine,TropGrande,Conflit,Immature,EntreeAbsente,FraisInsuffisants,Poussiere,Invalide(&'static str)}
struct Attente{octets:Vec<u8>,entrees:Vec<Id>,sorties:Vec<Id>,charge:usize,taux:u64,rang:u64}
/// A transaction that passed every cheap check, with the coins it spends: its signatures can be checked without any lock.
pub struct AVerifier{id:Id,tx:SignedTransaction,a:Attente,sources:HashMap<Id,IntentOutput>}
impl AVerifier{
    pub fn id(&self)->Id{self.id}
    /// Step 2, the only expensive one.
    pub fn signatures(&self)->Result<(),Refus>{novbit_bulletproofs::ledger::Ledger::new().check_pending(&self.tx,&self.sources).map_err(Refus::Invalide)}
    pub fn sorties(&self)->impl Iterator<Item=(Id,IntentOutput)>+'_{self.tx.output_ids.iter().copied().zip(self.tx.intent.outputs.iter().cloned())}
}
#[derive(Default)]
pub struct Mempool{lim:Limites,tx:HashMap<Id,Attente>,ordre:BTreeMap<u64,Id>,taux:BTreeSet<(u64,u64,Id)>,depense:HashMap<Id,Id>,cree:HashMap<Id,(Id,IntentOutput)>,total:usize,suivant:u64,pub evincees:u64}

impl Mempool{
    pub fn new(lim:Limites)->Self{Self{lim,suivant:1,..Self::default()}}
    pub fn len(&self)->usize{self.tx.len()}
    pub fn octets(&self)->usize{self.total}
    pub fn contient(&self,id:&Id)->bool{self.tx.contains_key(id)}
    #[cfg(feature="hybride01")] pub fn depensee(&self,piece:&Id)->bool{self.depense.contains_key(piece)}
    /// The waiting transaction that spends this coin.
    #[cfg(feature="hybride01")] pub fn prise_par(&self,piece:&Id)->Option<&Id>{self.depense.get(piece)}
    #[cfg(feature="hybride01")] pub fn cree(&self,piece:&Id)->bool{self.cree.contains_key(piece)}
    #[cfg(feature="hybride01")] pub fn en_attente(&self)->impl Iterator<Item=(&Id,&IntentOutput)>{self.cree.iter().map(|x|(x.0,&x.1.1))}
    pub fn brute(&self,id:&Id)->Option<&Vec<u8>>{self.tx.get(id).map(|a|&a.octets)}
    pub fn toutes(&self)->impl Iterator<Item=&[u8]>{self.ordre.values().map(|i|&self.tx[i].octets[..])}
    fn entree(&self,s:&ConsensusState,id:&Id)->Result<(),Refus>{
        if self.cree.contains_key(id){return Ok(());}
        if !s.ledger().contains(id){return Err(Refus::EntreeAbsente);}
        match s.coinbase_created_height(id){Some(h) if !is_mature(h,s.height()+1)=>Err(Refus::Immature),_=>Ok(())}
    }
    /// Cheap checks first, cryptography last. Refusal changes nothing. `confirmee`: already in a recent active block.
    pub fn admettre(&mut self,s:&ConsensusState,tx:&SignedTransaction,confirmee:bool)->Result<Id,Refus>{let v=self.examiner(s,tx,confirmee,&HashMap::new())?;v.signatures()?;self.accueillir(s,v,confirmee)}
    /// Step 1, under the node lock: everything but the signatures. `lot`: outputs of earlier transactions of the same batch.
    pub fn examiner(&self,s:&ConsensusState,tx:&SignedTransaction,confirmee:bool,lot:&HashMap<Id,IntentOutput>)->Result<AVerifier,Refus>{
        let id=tx.intent.intent_id().map_err(Refus::Invalide)?;
        if confirmee||self.tx.contains_key(&id)||tx.output_ids.iter().any(|o|s.ledger().contains(o)){return Err(Refus::Deja);}
        let octets=encode_transaction(tx).map_err(|_|Refus::TropGrande)?;if octets.len()>self.lim.par_tx{return Err(Refus::TropGrande);}
        if tx.intent.fee<self.lim.frais_par_octet.saturating_mul(octets.len() as u64){return Err(Refus::FraisInsuffisants);}
        #[cfg(feature="hybride01")] if tx.intent.outputs.iter().any(|o|o.amount<self.lim.poussiere){return Err(Refus::Poussiere);}
        for i in &tx.intent.inputs{if self.depense.contains_key(i){return Err(Refus::Conflit);}}
        for i in &tx.intent.inputs{if !lot.contains_key(i){self.entree(s,i)?;}}
        let a=self.fiche(tx,octets);self.place(&a)?;
        let sources=tx.intent.inputs.iter().filter_map(|i|self.cree.get(i).map(|x|&x.1).or_else(||lot.get(i)).or_else(||s.ledger().get(i).map(|o|&o.output)).map(|o|(*i,o.clone()))).collect();
        Ok(AVerifier{id,tx:tx.clone(),a,sources})
    }
    /// Step 3, under the lock again: things may have moved since step 1. An identifier binds owner and value, so a signature checked
    /// against a coin stays valid as long as that coin exists. The caller must have obtained `Ok` from `signatures`.
    pub fn accueillir(&mut self,s:&ConsensusState,v:AVerifier,confirmee:bool)->Result<Id,Refus>{
        if confirmee||self.tx.contains_key(&v.id)||v.tx.output_ids.iter().any(|o|s.ledger().contains(o)){return Err(Refus::Deja);}
        for i in &v.a.entrees{if self.depense.contains_key(i){return Err(Refus::Conflit);}}for i in &v.a.entrees{self.entree(s,i)?;}
        for x in self.place(&v.a)?{self.oter(&x);self.evincees+=1;}self.poser(v.id,v.a,&v.tx.intent.outputs);Ok(v.id)
    }
    fn fiche(&self,tx:&SignedTransaction,octets:Vec<u8>)->Attente{
        #[cfg(feature="hybride01")] let charge=tx.signatures.len();
        #[cfg(feature="preuves_agregees")] let charge=novbit_bulletproofs::agreg01::party_count(tx.intent.outputs.len()).unwrap_or(usize::MAX/2);
        #[cfg(not(any(feature="hybride01",feature="preuves_agregees")))] let charge=0;
        Attente{taux:u64::try_from(u128::from(tx.intent.fee)*1_000/octets.len().max(1) as u128).unwrap_or(u64::MAX),octets,entrees:tx.intent.inputs.clone(),sorties:tx.output_ids.clone(),charge,rang:0}
    }
    /// Who must leave for `a` to enter within BOTH limits. Only childless entries, never a parent of `a`. Nothing is removed here.
    /// The newcomer must promise at least a tenth more per byte: a promise is not a payment, so replacing again and again must end quickly.
    fn place(&self,a:&Attente)->Result<Vec<Id>,Refus>{
        let mut v=vec![];let(mut n,mut t)=(self.tx.len()+1,self.total+a.octets.len());if a.octets.len()>self.lim.octets{return Err(Refus::Pleine);}
        let mut parmi=self.taux.iter();
        while n>self.lim.nombre||t>self.lim.octets{
            let id=loop{let(x,_,id)=parmi.next().ok_or(Refus::Pleine)?;if x.saturating_add(x/10)>=a.taux||v.len()>=64{return Err(Refus::Pleine);}
                if self.tx[id].sorties.iter().all(|o|!self.depense.contains_key(o)&&!a.entrees.contains(o)){break *id;}};
            n-=1;t-=self.tx[&id].octets.len();v.push(id);
        }Ok(v)
    }
    fn poser(&mut self,id:Id,mut a:Attente,sorties:&[IntentOutput]){
        for i in &a.entrees{self.depense.insert(*i,id);}for(o,s) in a.sorties.iter().zip(sorties){self.cree.insert(*o,(id,s.clone()));}
        self.total+=a.octets.len();a.rang=self.suivant;self.suivant+=1;self.ordre.insert(a.rang,id);self.taux.insert((a.taux,u64::MAX-a.rang,id));self.tx.insert(id,a);
    }
    fn oter(&mut self,id:&Id)->Option<Attente>{
        let a=self.tx.remove(id)?;self.ordre.remove(&a.rang);self.taux.remove(&(a.taux,u64::MAX-a.rang,*id));self.total-=a.octets.len();
        for i in &a.entrees{self.depense.remove(i);}for o in &a.sorties{self.cree.remove(o);}Some(a)
    }
    fn oter_avec_descendants(&mut self,id:Id)->usize{let mut pile=vec![id];let mut n=0;while let Some(i)=pile.pop(){if let Some(a)=self.oter(&i){n+=1;pile.extend(a.sorties.iter().filter_map(|o|self.depense.get(o).copied()));}}n}
    /// After the chain moved. `blocs`: newly active on an extension. `reorganisee`: blocks left the chain, with or without transactions:
    /// everything is judged again, because even a reward may have disappeared. `annulees`: transactions of blocks that left the chain; the valid ones come back.
    /// Every return goes through the same limits as an arrival. Returns how many waiting transactions were dropped.
    pub fn suivre(&mut self,s:&ConsensusState,blocs:&[Block],annulees:Vec<SignedTransaction>,reorganisee:bool)->usize{
        let mut perdues=0;
        for b in blocs{for t in &b.transactions{let id=t.intent.intent_id().unwrap_or_default();self.oter(&id);
            for i in &t.intent.inputs{if let Some(x)=self.depense.get(i).copied(){perdues+=self.oter_avec_descendants(x);}}}}
        if !reorganisee{return perdues;}
        // The rest of the pool is read again in arrival order, after the returning ones, which can be its parents.
        let v:Vec<Id>=self.ordre.values().copied().collect();let anciens:Vec<(Id,Attente)>=v.into_iter().filter_map(|i|self.oter(&i).map(|a|(i,a))).collect();
        // their signatures were checked when their blocks were accepted
        for t in annulees{if self.examiner(s,&t,false,&HashMap::new()).and_then(|v|self.accueillir(s,v,false)).is_err_and(|r|r!=Refus::Deja){perdues+=1;}}
        for(id,a) in anciens{
            if self.tx.contains_key(&id){continue;}
            // Identifiers bind owner and value: a signature already checked stays valid while the inputs exist. Limits are checked again.
            let ok=a.entrees.iter().all(|i|!self.depense.contains_key(i)&&self.entree(s,i).is_ok())&&!a.sorties.iter().any(|o|s.ledger().contains(o));
            match(ok.then(||self.place(&a)),decode_transaction(&a.octets)){(Some(Ok(x)),Ok(t))=>{for i in x{self.oter(&i);perdues+=1;}self.poser(id,a,&t.intent.outputs);}_=>perdues+=1}
        }self.evincees+=perdues as u64;perdues
    }
    /// Highest fee per byte first, parents before children, within the consensus limits.
    pub fn modele(&self,s:&ConsensusState)->Vec<SignedTransaction>{
        let mut pris:Vec<SignedTransaction>=vec![];let(mut faits,mut cree)=(HashSet::new(),HashSet::new());
        #[cfg(feature="hybride01")] let mut reste=novbit_bulletproofs::hybride01::MAX_AUTORISATIONS_BLOC;
        #[cfg(feature="preuves_agregees")] let mut reste=novbit_bulletproofs::block::MAX_BLOCK_PROOF_PARTIES-2; // reward
        #[cfg(not(any(feature="hybride01",feature="preuves_agregees")))] let mut reste=usize::MAX;
        loop{let mut bouge=false;
            for(_,_,id) in self.taux.iter().rev(){
                if pris.len()>=MAX_TRANSACTIONS{return pris;}let a=&self.tx[id];
                if faits.contains(id)||a.charge>reste||!a.entrees.iter().all(|i|cree.contains(i)||s.ledger().contains(i)){continue;}
                let Ok(t)=decode_transaction(&a.octets) else{continue};reste-=a.charge;faits.insert(*id);cree.extend(a.sorties.iter().copied());pris.push(t);bouge=true;
            }
            if !bouge{return pris;}
        }
    }
    /// Announcement cursor: identifiers of rank > `apres`, at most `nombre`, parents first, and the new cursor.
    pub fn apres(&self,apres:u64,nombre:usize)->(Vec<Id>,u64){let v:Vec<(u64,Id)>=self.ordre.range(apres.saturating_add(1)..).take(nombre).map(|(r,i)|(*r,*i)).collect();let c=v.last().map_or(apres,|x|x.0);(v.into_iter().map(|x|x.1).collect(),c)}
    #[cfg(test)] pub fn coherent(&self)->bool{self.total==self.tx.values().map(|a|a.octets.len()).sum::<usize>()&&self.tx.len()<=self.lim.nombre&&self.total<=self.lim.octets&&self.ordre.len()==self.tx.len()&&self.taux.len()==self.tx.len()&&self.depense.len()==self.tx.values().map(|a|a.entrees.len()).sum::<usize>()&&self.cree.len()==self.tx.values().map(|a|a.sorties.len()).sum::<usize>()&&self.cree.values().all(|x|self.tx.contains_key(&x.0))}
}
