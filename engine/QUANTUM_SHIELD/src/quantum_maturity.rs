use super::Settlement;
use std::collections::BTreeMap;
use crate::quantum_replay::Id;
use crate::quantum_block::{BlockEntry, MAX_TRANSACTIONS};
use crate::quantum_money::{is_mature, reward, COINBASE_MATURITY};
use crate::quantum_ledger::QuantumLedger;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MatureSettlement {
    settlement: Settlement,
    locks: BTreeMap<u64, (Id, u64)>,
}

impl MatureSettlement {
    pub(crate) fn experimental(chain: Id)
        -> Result<Self, &'static str>
    {
        Ok(Self {
            settlement: Settlement::experimental(chain)?,
            locks: BTreeMap::new(),
        })
    }

    pub(crate) fn height(&self) -> u64 {
        self.settlement.height()
    }

    pub(crate) fn issued(&self) -> u64 {
        self.settlement.issued()
    }

    pub(crate) fn ledger(&self) -> &QuantumLedger {
        self.settlement.ledger()
    }

    pub(crate) fn locked(&self, owner: &Id)
        -> Result<u64, &'static str>
    {
        self.locks.values()
            .filter(|(id, _)| id == owner)
            .try_fold(0u64, |sum, (_, amount)| {
                sum.checked_add(*amount)
                    .ok_or("locked amount overflow")
            })
    }

    pub(crate) fn available(&self, owner: &Id)
        -> Result<u64, &'static str>
    {
        self.ledger().balance(owner)
            .checked_sub(self.locked(owner)?)
            .ok_or("invalid locked balance")
    }

    pub(crate) fn invariant(&self) -> bool {
        if !self.settlement.invariant()
            || self.ledger().fees() != 0
            || self.locks.len() > COINBASE_MATURITY as usize
        {
            return false;
        }

        for (height, (owner, amount)) in &self.locks {
            if *height == 0
                || *height > self.height()
                || *owner == [0; 32]
                || *amount == 0
                || is_mature(*height, self.height())
                || self.available(owner).is_err()
            {
                return false;
            }
        }

        true
    }

    pub(crate) fn settle(
        &mut self,
        height: u64,
        miner: Id,
        entries: &[BlockEntry],
        timestamp: u64,
        coinbase: u64,
    ) -> Result<(), &'static str> {
        if !self.invariant() {
            return Err("invalid maturity state");
        }

        if height != self.height()
            .checked_add(1)
            .ok_or("height overflow")?
        {
            return Err("wrong height");
        }

        if miner == [0; 32] || timestamp == 0 {
            return Err("invalid block parameters");
        }

        if entries.len() > MAX_TRANSACTIONS {
            return Err("too many transactions");
        }

        let mut candidate = self.clone();

        // Unlock only at the consensus spending height.
        candidate.locks.retain(|created, _| {
            !is_mature(*created, height)
        });

        // Sequential simulation prevents spending locked
        // rewards, including fees and same-block transfers.
        let mut simulation = candidate.ledger().clone();

        for entry in entries {
            let tx = &entry.transaction.transaction;

            tx.canonical_bytes()?;

            let debit = tx.amount.checked_add(tx.fee)
                .ok_or("debit overflow")?;

            let available = simulation.balance(&tx.sender)
                .checked_sub(candidate.locked(&tx.sender)?)
                .ok_or("invalid locked balance")?;

            if debit > available {
                return Err("immature or insufficient funds");
            }

            simulation.apply(
                &entry.transaction,
                &entry.public,
                timestamp
            )?;
        }

        // Reuse the previously validated monetary settlement.
        candidate.settlement.settle(
            height, miner, entries, timestamp, coinbase
        )?;

        // Both newly issued rewards and verified fees mature.
        if coinbase > 0 {
            if candidate.locks.insert(
                height, (miner, coinbase)
            ).is_some() {
                return Err("duplicate reward lock");
            }
        }

        if !candidate.invariant() {
            return Err("final maturity invariant failure");
        }

        *self = candidate;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quantum::{
        generate_keys, key_id,
        HybridPublicKey, HybridSecretKey
    };
    use crate::quantum_replay::{NETWORK, VERSION};
    use crate::quantum_transaction::{
        Transaction, sign_transaction
    };
    use crate::quantum_money::UNIT;

    const CHAIN: Id = [42; 32];
    const MINER: Id = [8; 32];
    const RECIPIENT: Id = [7; 32];
    const NOW: u64 = 100_000;

    fn fresh() -> MatureSettlement {
        MatureSettlement::experimental(CHAIN).unwrap()
    }

    fn advance(s: &mut MatureSettlement, end: u64, miner: Id) {
        while s.height() < end {
            let h = s.height() + 1;
            s.settle(h, miner, &[], NOW + h, reward(h))
                .unwrap();
        }
    }

    fn funded(end: u64)
        -> (MatureSettlement, HybridPublicKey, HybridSecretKey)
    {
        let (p, k) = generate_keys().unwrap();
        let mut s = fresh();
        advance(&mut s, 1, key_id(&p));
        advance(&mut s, end, MINER);
        (s, p, k)
    }

    fn entry(
        p: &HybridPublicKey,
        k: &HybridSecretKey,
        recipient: Id,
        amount: u64,
        fee: u64,
        nonce: u64,
    ) -> BlockEntry {
        BlockEntry {
            transaction: sign_transaction(
                Transaction {
                    network: NETWORK.to_vec(),
                    version: VERSION,
                    chain_id: CHAIN,
                    sender: key_id(p),
                    recipient,
                    amount,
                    fee,
                    nonce,
                    valid_from: NOW,
                    expires_at: NOW + 1000,
                },
                p, k
            ).unwrap(),
            public: p.clone(),
        }
    }

    fn reject(
        s: &mut MatureSettlement,
        h: u64,
        miner: Id,
        entries: &[BlockEntry],
        timestamp: u64,
        coinbase: u64,
    ) {
        let before = s.clone();
        assert!(s.settle(
            h, miner, entries, timestamp, coinbase
        ).is_err());
        assert_eq!(*s, before);
    }

    #[test]
    fn maturity_01_genesis() {
        let s = fresh();
        assert_eq!(s.height(), 0);
        assert_eq!(s.issued(), 0);
        assert!(s.invariant());
    }

    #[test]
    fn maturity_02_invalid_chain() {
        assert!(MatureSettlement::experimental([0;32]).is_err());
    }

    #[test]
    fn maturity_03_first_reward() {
        let mut s = fresh();
        advance(&mut s, 1, MINER);
        assert_eq!(s.issued(), 50 * UNIT);
    }

    #[test]
    fn maturity_04_first_lock() {
        let mut s = fresh();
        advance(&mut s, 1, MINER);
        assert_eq!(s.locked(&MINER), Ok(50 * UNIT));
    }

    #[test]
    fn maturity_05_no_available_reward() {
        let mut s = fresh();
        advance(&mut s, 1, MINER);
        assert_eq!(s.available(&MINER), Ok(0));
    }

    #[test]
    fn maturity_06_premature_spend() {
        let (mut s,p,k) = funded(1);
        let tx = entry(&p,&k,RECIPIENT,1,0,1);
        reject(&mut s,2,MINER,&[tx],NOW+2,reward(2));
    }

    #[test]
    fn maturity_07_boundary_99() {
        let (mut s,p,k) = funded(99);
        let tx = entry(&p,&k,RECIPIENT,1,0,1);
        reject(&mut s,100,MINER,&[tx],NOW+100,reward(100));
    }

    #[test]
    fn maturity_08_boundary_100() {
        let (mut s,p,k) = funded(100);
        let tx = entry(&p,&k,RECIPIENT,UNIT,0,1);
        s.settle(101,MINER,&[tx],NOW+101,reward(101)).unwrap();
        assert_eq!(s.ledger().balance(&RECIPIENT),UNIT);
    }

    #[test]
    fn maturity_09_automatic_unlock() {
        let mut s = fresh();
        advance(&mut s,101,MINER);
        assert_eq!(s.available(&MINER),Ok(50*UNIT));
    }

    #[test]
    fn maturity_10_multiple_locks() {
        let mut s = fresh();
        advance(&mut s,100,MINER);
        assert_eq!(s.locked(&MINER),Ok(5000*UNIT));
        assert_eq!(s.available(&MINER),Ok(0));
    }

    #[test]
    fn maturity_11_bounded_lock_window() {
        let mut s = fresh();
        advance(&mut s,1000,MINER);
        assert_eq!(s.locks.len(),100);
        assert!(s.invariant());
    }

    #[test]
    fn maturity_12_unknown_account() {
        let s = fresh();
        assert_eq!(s.available(&RECIPIENT),Ok(0));
    }

    #[test]
    fn maturity_13_wrong_height() {
        reject(&mut fresh(),2,MINER,&[],NOW,reward(2));
    }

    #[test]
    fn maturity_14_zero_miner() {
        reject(&mut fresh(),1,[0;32],&[],NOW,reward(1));
    }

    #[test]
    fn maturity_15_zero_timestamp() {
        reject(&mut fresh(),1,MINER,&[],0,reward(1));
    }

    #[test]
    fn maturity_16_excessive_reward() {
        reject(&mut fresh(),1,MINER,&[],NOW,reward(1)+1);
    }

    #[test]
    fn maturity_17_missing_reward() {
        reject(&mut fresh(),1,MINER,&[],NOW,reward(1)-1);
    }

    #[test]
    fn maturity_18_fee_locked() {
        let (mut s,p,k) = funded(100);
        let tx = entry(&p,&k,RECIPIENT,UNIT,UNIT,1);
        s.settle(101,MINER,&[tx],NOW+101,reward(101)+UNIT)
            .unwrap();
        assert_eq!(s.locks.get(&101),Some(&(MINER,51*UNIT)));
    }

    #[test]
    fn maturity_19_fee_not_new_money() {
        let (mut s,p,k) = funded(100);
        let tx = entry(&p,&k,RECIPIENT,UNIT,UNIT,1);
        s.settle(101,MINER,&[tx],NOW+101,reward(101)+UNIT)
            .unwrap();
        assert_eq!(s.issued(),5050*UNIT);
        assert_eq!(s.ledger().fees(),0);
    }

    #[test]
    fn maturity_20_fee_exceeds_available() {
        let (mut s,p,k) = funded(100);
        let tx = entry(&p,&k,RECIPIENT,50*UNIT,1,1);
        reject(&mut s,101,MINER,&[tx],NOW+101,reward(101)+1);
    }

    #[test]
    fn maturity_21_exact_available() {
        let (mut s,p,k) = funded(100);
        let tx = entry(&p,&k,RECIPIENT,49*UNIT,UNIT,1);
        s.settle(101,MINER,&[tx],NOW+101,reward(101)+UNIT)
            .unwrap();
        assert_eq!(s.available(&key_id(&p)),Ok(0));
    }

    #[test]
    fn maturity_22_double_spend() {
        let (mut s,p,k) = funded(100);
        let a = entry(&p,&k,RECIPIENT,30*UNIT,0,1);
        let b = entry(&p,&k,RECIPIENT,30*UNIT,0,2);
        reject(&mut s,101,MINER,&[a,b],NOW+101,reward(101));
    }

    #[test]
    fn maturity_23_replay() {
        let (mut s,p,k) = funded(100);
        let tx = entry(&p,&k,RECIPIENT,UNIT,0,1);
        reject(&mut s,101,MINER,&[tx.clone(),tx],
            NOW+101,reward(101));
    }

    #[test]
    fn maturity_24_classical_forgery() {
        let (mut s,p,k) = funded(100);
        let mut tx = entry(&p,&k,RECIPIENT,UNIT,0,1);
        tx.transaction.authorization.signature.classical[0] ^= 1;
        reject(&mut s,101,MINER,&[tx],NOW+101,reward(101));
    }

    #[test]
    fn maturity_25_quantum_forgery() {
        let (mut s,p,k) = funded(100);
        let mut tx = entry(&p,&k,RECIPIENT,UNIT,0,1);
        tx.transaction.authorization.signature.quantum[0] ^= 1;
        reject(&mut s,101,MINER,&[tx],NOW+101,reward(101));
    }

    #[test]
    fn maturity_26_same_block_incoming_funds() {
        let (mut s,p,k) = funded(100);
        let (q,l) = generate_keys().unwrap();
        let a = entry(&p,&k,key_id(&q),10*UNIT,0,1);
        let b = entry(&q,&l,RECIPIENT,5*UNIT,0,1);
        s.settle(101,MINER,&[a,b],NOW+101,reward(101)).unwrap();
        assert_eq!(s.available(&key_id(&q)),Ok(5*UNIT));
    }

    #[test]
    fn maturity_27_self_transfer_cannot_unlock() {
        let (mut s,p,k) = funded(1);
        let tx = entry(&p,&k,key_id(&p),UNIT,0,1);
        reject(&mut s,2,MINER,&[tx],NOW+2,reward(2));
    }

    #[test]
    fn maturity_28_atomic_unlock_rollback() {
        let (mut s,p,k) = funded(100);
        let tx = entry(&p,&k,RECIPIENT,UNIT,0,1);
        reject(&mut s,101,MINER,&[tx.clone()],
            NOW+101,reward(101)+1);
        assert_eq!(s.locked(&key_id(&p)),Ok(50*UNIT));
        s.settle(101,MINER,&[tx],NOW+101,reward(101)).unwrap();
        assert_eq!(s.locked(&key_id(&p)),Ok(0));
    }

    #[test]
    fn maturity_29_deterministic_state() {
        let mut a = fresh();
        let mut b = fresh();
        advance(&mut a,250,MINER);
        advance(&mut b,250,MINER);
        assert_eq!(a,b);
    }

    #[test]
    fn maturity_30_conservation() {
        let mut s = fresh();
        advance(&mut s,1000,MINER);
        assert_eq!(s.issued(),50_000*UNIT);
        assert_eq!(s.ledger().total(),Ok(s.issued()));
        assert_eq!(s.locked(&MINER),Ok(5000*UNIT));
        assert_eq!(s.available(&MINER),Ok(45_000*UNIT));
        assert!(s.invariant());

        println!("Reward maturity: OK");
        println!("Locked fees: OK");
        println!("Monetary conservation: OK");
        println!("Historical funds: NOT USED");
        println!("Integrated consensus: PENDING");
    }
}
#[path = "quantum_consensus.rs"]
pub(crate) mod quantum_consensus;
