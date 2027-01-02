//! Laboratory transaction factory: synthetic rewards, ephemeral in-memory keys, no wallet file.
//! Compiled only for tests or with the feature `demo_tx`. It BUILDS blocks and never changes which
//! blocks are valid: every block goes through the ordinary `apply_block`.
use super::wire::{err,R};
use std::{collections::VecDeque,sync::atomic::{AtomicUsize,Ordering},sync::Mutex,thread};
use ed25519_dalek::SigningKey;
use novbit_bulletproofs::{
    block::{Block,Coinbase},consensus::{ConsensusState,valid_work},
    crypto::{create_output,generate_key,prove_range,public_key,random_blinding,Scalar},
    money::{reward,COINBASE_MATURITY,UNIT},transaction::SignedTransaction,
    transaction_intent::{TransactionIntent,NETWORK,VERSION},
};

#[derive(Clone,Copy)]
pub struct Coin{pub id:[u8;32],pub amount:u64,pub blind:Scalar}
pub struct Factory{pub blocks:Vec<Block>,pub state:ConsensusState,key:SigningKey,at:u64}

/// Ordinary signed payment of `inputs`, all owned by `from`, to explicit outputs.
pub fn pay(from:&SigningKey,inputs:&[Coin],outs:&[([u8;32],u64,Scalar)],fee:u64)->R<(SignedTransaction,Vec<Coin>)>{
    let mut outputs=Vec::new();let mut open=Vec::new();
    for(o,a,b) in outs{outputs.push(create_output(*o,*a,b).map_err(err)?);open.push((*a,b));}
    let mut tx=SignedTransaction::new(TransactionIntent{network:NETWORK.to_vec(),version:VERSION,
        inputs:inputs.iter().map(|c|c.id).collect(),outputs,range_proof:prove_range(&open).map_err(err)?,fee}).map_err(err)?;
    tx.sign(&vec![from;inputs.len()]).map_err(err)?;
    let coins=outs.iter().zip(&tx.output_ids).map(|((_,a,b),id)|Coin{id:*id,amount:*a,blind:*b}).collect();
    Ok((tx,coins))
}
/// Equal split into `k` outputs of the same synthetic owner; the last blinding is forced (no excess term).
pub fn split(key:&SigningKey,inputs:&[Coin],k:usize)->R<(SignedTransaction,Vec<Coin>)>{
    let total:u64=inputs.iter().map(|c|c.amount).sum();
    let mut rest=inputs.iter().fold(Scalar::ZERO,|s,c|s+c.blind);
    let part=total/k as u64;let mut outs=Vec::new();
    for i in 0..k{
        let(a,b)=if i+1==k{(total-part*(k as u64-1),rest)}else{(part,random_blinding())};
        rest-=b;outs.push((public_key(key),a,b));
    }
    pay(key,inputs,&outs,0)
}
impl Factory{
    pub fn new(blocks:&[Block],state:&ConsensusState,at:u64)->Self{
        Self{blocks:blocks.to_vec(),state:state.clone(),key:generate_key(),at}
    }
    pub fn push(&mut self,owner:&SigningKey,txs:Vec<SignedTransaction>,anchors:usize)->R<Coin>{
        let s=&mut self.state;let blind=random_blinding();
        let mut b=Block::new(s.height()+1,s.tip(),s.timestamp()+600,s.next_bits());
        let amount=reward(b.height).checked_add(txs.iter().map(|t|t.intent.fee).sum()).ok_or("amount")?;
        b.transactions=txs;
        b.coinbase=Some(Coinbase{id:[0;32],output:create_output(public_key(owner),amount,&blind).map_err(err)?,
            range_proof:prove_range(&[(amount,&blind)]).map_err(err)?,blinding:blind.to_bytes()});
        if anchors>0{
            b.enable_anchors().map_err(err)?;
            for i in 0..anchors{b.add_anchor([i as u8+1;32]).map_err(err)?;}
        }
        b.seal().map_err(err)?;
        // Mine on the fixed header only: hashing the whole body per nonce would be useless work.
        let mut h=b.header().map_err(err)?;
        h.nonce=(0..1_000_000u64).find(|n|{h.nonce=*n;valid_work(&h.hash(),b.bits)}).ok_or("mining budget exhausted")?;
        b.nonce=h.nonce;b.hash=b.calculate_hash().map_err(err)?;
        s.apply_block(&b,self.at).map_err(err)?;
        let id=b.coinbase.as_ref().unwrap().id;self.blocks.push(b);
        Ok(Coin{id,amount,blind})
    }
    /// One coinbase owned by the factory, then enough blocks for it to be spendable by the next one.
    pub fn mature(&mut self)->R<Coin>{
        let k=self.key.clone();let first=self.push(&k,Vec::new(),0)?;
        for _ in 1..COINBASE_MATURITY{self.push(&generate_key(),Vec::new(),0)?;}
        Ok(first)
    }
    /// Payment with fee and change, then a block spending only ONE of its two outputs.
    pub fn partial_spend(&mut self)->R<()>{
        const FEE:u64=1_000;
        let first=self.mature()?;let bob=generate_key();let carol=generate_key();
        let b=random_blinding();let to_bob=30*UNIT;let me=self.key.clone();
        let(t1,coins)=pay(&me,&[first],&[(public_key(&bob),to_bob,b),
            (public_key(&me),first.amount-to_bob-FEE,first.blind-b)],FEE)?;
        self.push(&generate_key(),vec![t1],0)?;
        let(t2,_)=pay(&bob,&coins[..1],&[(public_key(&carol),to_bob-FEE,b)],FEE)?;
        self.push(&generate_key(),vec![t2],0)?;Ok(())
    }
    /// One block made of the given (inputs, outputs) shapes; proofs are built on all available cores.
    pub fn shaped(&mut self,purse:&mut VecDeque<Coin>,shapes:&[(usize,usize)],anchors:usize)->R<()>{
        let mut jobs=Vec::new();
        for(i,k) in shapes{
            if purse.len()<*i{return Err("synthetic purse empty".into());}
            jobs.push((purse.drain(..*i).collect::<Vec<_>>(),*k));
        }
        let next=AtomicUsize::new(0);let done=Mutex::new(Vec::new());let key=&self.key;
        thread::scope(|s|{for _ in 0..thread::available_parallelism().map_or(1,|n|n.get()){s.spawn(||loop{
            let n=next.fetch_add(1,Ordering::Relaxed);let Some((c,k))=jobs.get(n) else{break};
            let r=split(key,c,*k);done.lock().unwrap().push((n,r));
        });}});
        let mut done=done.into_inner().unwrap();done.sort_by_key(|(n,_)|*n);
        let mut txs=Vec::new();
        for(_,r) in done{let(t,c)=r?;txs.push(t);purse.extend(c);}
        self.push(&generate_key(),txs,anchors)?;Ok(())
    }
    /// Real valid blocks at the limits of the AGREG01 profile, in this order at the end of the branch:
    /// 1. proof budget exactly 4 096, one input per transaction;
    /// 2. same budget, 64 inputs per transaction (the auditor's example);
    /// 3. the largest valid encoded block: 64 transactions, 64 inputs each, 64 anchors.
    pub fn limits(&mut self)->R<()>{
        let first=self.mature()?;let mut purse=VecDeque::from([first]);
        self.shaped(&mut purse,&[(1,64)],0)?;
        for _ in 0..4{self.shaped(&mut purse,&[(1,64);31],0)?;}
        let full=|i:usize|{let mut v=vec![(i,64);31];v.extend([32,16,8,4,2,1].map(|k|(i,k)));v};
        self.shaped(&mut purse,&full(1),0)?;
        self.shaped(&mut purse,&full(64),0)?;
        let mut big=vec![(64,32);59];big.extend([(64,64),(64,64),(64,16),(64,8),(64,4)]);
        self.shaped(&mut purse,&big,64)
    }
}
