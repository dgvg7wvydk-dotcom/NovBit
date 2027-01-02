use super::QuantumLedger;

use crate::quantum_replay::Id;

use crate::quantum_money::{
    MonetaryState,
    allowed_coinbase,
    reward,
    MAX_SUPPLY
};

// Internal experimental settlement.
// Not a public minting API.
// Maturity and proof of work must be enforced
// by the future integrated consensus.

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settlement {
    ledger: QuantumLedger,
    money: MonetaryState,
}

impl Settlement {

    pub(crate) fn experimental(
        chain_id: Id
    ) -> Result<Self, &'static str> {

        Ok(Self {
            ledger: QuantumLedger::experimental(
                chain_id, &[]
            )?,
            money: MonetaryState::experimental_genesis(),
        })
    }

    pub(crate) fn ledger(&self) -> &QuantumLedger {
        &self.ledger
    }

    pub(crate) fn height(&self) -> u64 {
        self.money.height()
    }

    pub(crate) fn issued(&self) -> u64 {
        self.money.issued()
    }

    pub(crate) fn invariant(&self) -> bool {

        self.money.invariant()
            && self.ledger.invariant()
            && self.ledger.issued() == self.money.issued()
            && self.issued() <= MAX_SUPPLY
    }

    pub(crate) fn settle(
        &mut self,
        height: u64,
        miner: Id,
        entries: &[crate::quantum_block::BlockEntry],
        timestamp: u64,
        claimed_coinbase: u64
    ) -> Result<(), &'static str> {

        if !self.invariant() {
            return Err("invalid initial state");
        }

        if miner == [0; 32] {
            return Err("invalid miner");
        }

        if timestamp == 0 {
            return Err("invalid timestamp");
        }

        if entries.len() >
            crate::quantum_block::MAX_TRANSACTIONS {
            return Err("too many transactions");
        }

        if self.ledger.fees != 0 {
            return Err("unsettled previous fees");
        }

        if height != self.height()
            .checked_add(1)
            .ok_or("height exhausted")? {
            return Err("wrong height");
        }

        let mut candidate = self.clone();

        // Verify all transactions before calculating fees.
        for entry in entries {

            candidate.ledger.apply(
                &entry.transaction,
                &entry.public,
                timestamp
            )?;
        }

        let verified_fees = candidate.ledger.fees;

        let expected = allowed_coinbase(
            height, verified_fees
        )?;

        if claimed_coinbase != expected {
            return Err("wrong coinbase");
        }

        candidate.money.apply_block(
            height,
            verified_fees,
            claimed_coinbase
        )?;

        let balance = candidate.ledger.balance(&miner)
            .checked_add(claimed_coinbase)
            .ok_or("miner balance overflow")?;

        candidate.ledger.set_balance(miner, balance);

        // Fees are redistributed, not newly issued.
        candidate.ledger.fees = 0;

        candidate.ledger.issued = candidate.ledger.issued
            .checked_add(reward(height))
            .ok_or("issuance overflow")?;

        if !candidate.invariant() {
            return Err("final monetary invariant failure");
        }

        *self = candidate;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::quantum::{
        generate_keys,
        key_id,
        HybridPublicKey,
        HybridSecretKey
    };

    use crate::quantum_block::BlockEntry;

    use crate::quantum_replay::{
        NETWORK, VERSION
    };

    use crate::quantum_transaction::{
        Transaction, sign_transaction
    };

    use crate::quantum_money::UNIT;

    const CHAIN: Id = [42; 32];
    const MINER: Id = [8; 32];
    const NOW: u64 = 100_000;

    fn fresh() -> Settlement {
        Settlement::experimental(CHAIN).unwrap()
    }

    fn funded() -> (
        Settlement,
        HybridPublicKey,
        HybridSecretKey
    ) {

        let (public, secret) =
            generate_keys().unwrap();

        let mut state = fresh();

        state.settle(
            1, key_id(&public), &[],
            NOW, reward(1)
        ).unwrap();

        (state, public, secret)
    }

    fn entry(
        public: &HybridPublicKey,
        secret: &HybridSecretKey,
        amount: u64,
        fee: u64,
        nonce: u64
    ) -> BlockEntry {

        let transaction = sign_transaction(
            Transaction {
                network: NETWORK.to_vec(),
                version: VERSION,
                chain_id: CHAIN,
                sender: key_id(public),
                recipient: [7; 32],
                amount,
                fee,
                nonce,
                valid_from: NOW,
                expires_at: NOW + 600,
            },
            public,
            secret
        ).unwrap();

        BlockEntry {
            transaction,
            public: public.clone(),
        }
    }

    fn reject(
        state: &mut Settlement,
        height: u64,
        miner: Id,
        entries: &[BlockEntry],
        timestamp: u64,
        coinbase: u64
    ) {

        let before = state.clone();

        assert!(state.settle(
            height, miner, entries,
            timestamp, coinbase
        ).is_err());

        assert_eq!(*state, before);
    }

    #[test]
    fn settlement_01_genesis() {
        let s = fresh();
        assert_eq!(s.height(), 0);
        assert_eq!(s.issued(), 0);
        assert!(s.invariant());
    }

    #[test]
    fn settlement_02_invalid_chain() {
        assert!(
            Settlement::experimental([0; 32]).is_err()
        );
    }

    #[test]
    fn settlement_03_first_reward() {
        let mut s = fresh();
        s.settle(1, MINER, &[], NOW, reward(1))
            .unwrap();
        assert_eq!(s.issued(), 50 * UNIT);
    }

    #[test]
    fn settlement_04_miner_balance() {
        let mut s = fresh();
        s.settle(1, MINER, &[], NOW, reward(1))
            .unwrap();
        assert_eq!(
            s.ledger().balance(&MINER), 50 * UNIT
        );
    }

    #[test]
    fn settlement_05_excessive_reward() {
        reject(
            &mut fresh(), 1, MINER, &[],
            NOW, reward(1) + 1
        );
    }

    #[test]
    fn settlement_06_insufficient_reward() {
        reject(
            &mut fresh(), 1, MINER, &[],
            NOW, reward(1) - 1
        );
    }

    #[test]
    fn settlement_07_zero_miner() {
        reject(
            &mut fresh(), 1, [0; 32], &[],
            NOW, reward(1)
        );
    }

    #[test]
    fn settlement_08_zero_timestamp() {
        reject(
            &mut fresh(), 1, MINER, &[],
            0, reward(1)
        );
    }

    #[test]
    fn settlement_09_genesis_reward_rejected() {
        reject(
            &mut fresh(), 0, MINER, &[],
            NOW, 0
        );
    }

    #[test]
    fn settlement_10_skipped_height() {
        reject(
            &mut fresh(), 2, MINER, &[],
            NOW, reward(2)
        );
    }

    #[test]
    fn settlement_11_duplicate_height() {
        let mut s = fresh();
        s.settle(1, MINER, &[], NOW, reward(1))
            .unwrap();

        reject(
            &mut s, 1, MINER, &[],
            NOW, reward(1)
        );
    }

    #[test]
    fn settlement_12_multiple_rewards() {
        let mut s = fresh();

        for h in 1..=10 {
            s.settle(
                h, MINER, &[], NOW + h, reward(h)
            ).unwrap();
        }

        assert_eq!(s.issued(), 500 * UNIT);
        assert_eq!(
            s.ledger().balance(&MINER), 500 * UNIT
        );
    }

    #[test]
    fn settlement_13_fees_redistributed() {
        let (mut s, p, k) = funded();
        let tx = entry(&p, &k, 10 * UNIT, UNIT, 1);

        s.settle(
            2, MINER, &[tx],
            NOW + 1, reward(2) + UNIT
        ).unwrap();

        assert_eq!(
            s.ledger().balance(&MINER), 51 * UNIT
        );
        assert_eq!(s.ledger().fees(), 0);
        assert_eq!(s.issued(), 100 * UNIT);
    }

    #[test]
    fn settlement_14_sender_balance() {
        let (mut s, p, k) = funded();
        let tx = entry(&p, &k, 10 * UNIT, UNIT, 1);

        s.settle(
            2, MINER, &[tx],
            NOW + 1, reward(2) + UNIT
        ).unwrap();

        assert_eq!(
            s.ledger().balance(&key_id(&p)),
            39 * UNIT
        );
    }

    #[test]
    fn settlement_15_recipient_balance() {
        let (mut s, p, k) = funded();
        let tx = entry(&p, &k, 10 * UNIT, UNIT, 1);

        s.settle(
            2, MINER, &[tx],
            NOW + 1, reward(2) + UNIT
        ).unwrap();

        assert_eq!(
            s.ledger().balance(&[7; 32]),
            10 * UNIT
        );
    }

    #[test]
    fn settlement_16_fictitious_fees() {
        reject(
            &mut fresh(), 1, MINER, &[],
            NOW, reward(1) + UNIT
        );
    }

    #[test]
    fn settlement_17_wrong_fee_claim() {
        let (mut s, p, k) = funded();
        let tx = entry(&p, &k, UNIT, UNIT, 1);

        reject(
            &mut s, 2, MINER, &[tx],
            NOW + 1, reward(2)
        );
    }

    #[test]
    fn settlement_18_insufficient_balance() {
        let (mut s, p, k) = funded();
        let tx = entry(&p, &k, 51 * UNIT, 0, 1);

        reject(
            &mut s, 2, MINER, &[tx],
            NOW + 1, reward(2)
        );
    }

    #[test]
    fn settlement_19_classical_forgery() {
        let (mut s, p, k) = funded();
        let mut tx = entry(&p, &k, UNIT, 0, 1);

        tx.transaction.authorization
            .signature.classical[0] ^= 1;

        reject(
            &mut s, 2, MINER, &[tx],
            NOW + 1, reward(2)
        );
    }

    #[test]
    fn settlement_20_quantum_forgery() {
        let (mut s, p, k) = funded();
        let mut tx = entry(&p, &k, UNIT, 0, 1);

        tx.transaction.authorization
            .signature.quantum[0] ^= 1;

        reject(
            &mut s, 2, MINER, &[tx],
            NOW + 1, reward(2)
        );
    }

    #[test]
    fn settlement_21_duplicate_transaction() {
        let (mut s, p, k) = funded();
        let tx = entry(&p, &k, UNIT, 0, 1);

        reject(
            &mut s, 2, MINER, &[tx.clone(), tx],
            NOW + 1, reward(2)
        );
    }

    #[test]
    fn settlement_22_double_spend() {
        let (mut s, p, k) = funded();

        let a = entry(&p, &k, 30 * UNIT, 0, 1);
        let b = entry(&p, &k, 30 * UNIT, 0, 2);

        reject(
            &mut s, 2, MINER, &[a, b],
            NOW + 1, reward(2)
        );
    }

    #[test]
    fn settlement_23_expired_transaction() {
        let (mut s, p, k) = funded();
        let tx = entry(&p, &k, UNIT, 0, 1);

        reject(
            &mut s, 2, MINER, &[tx],
            NOW + 600, reward(2)
        );
    }

    #[test]
    fn settlement_24_wrong_chain() {
        let (mut s, p, k) = funded();
        let mut tx = entry(&p, &k, UNIT, 0, 1);

        tx.transaction.transaction.chain_id = [9; 32];

        reject(
            &mut s, 2, MINER, &[tx],
            NOW + 1, reward(2)
        );
    }

    #[test]
    fn settlement_25_multiple_fees() {
        let (mut s, p, k) = funded();

        let a = entry(&p, &k, UNIT, 2, 1);
        let b = entry(&p, &k, UNIT, 3, 2);

        s.settle(
            2, MINER, &[a, b],
            NOW + 1, reward(2) + 5
        ).unwrap();

        assert_eq!(
            s.ledger().balance(&MINER),
            reward(2) + 5
        );

        assert_eq!(s.issued(), 100 * UNIT);
    }

    #[test]
    fn settlement_26_transaction_limit() {
        let (mut s, p, k) = funded();

        let tx = entry(&p, &k, 1, 0, 1);

        let entries = vec![
            tx;
            crate::quantum_block::MAX_TRANSACTIONS + 1
        ];

        reject(
            &mut s, 2, MINER, &entries,
            NOW + 1, reward(2)
        );
    }

    #[test]
    fn settlement_27_invalid_then_valid() {
        let (mut s, p, k) = funded();

        let tx = entry(&p, &k, UNIT, 1, 1);

        reject(
            &mut s, 2, MINER, &[tx.clone()],
            NOW + 1, reward(2)
        );

        s.settle(
            2, MINER, &[tx],
            NOW + 1, reward(2) + 1
        ).unwrap();

        assert_eq!(s.height(), 2);
    }

    #[test]
    fn settlement_28_deterministic_state() {
        let mut a = fresh();
        let mut b = fresh();

        for h in 1..=20 {

            a.settle(
                h, MINER, &[], NOW + h, reward(h)
            ).unwrap();

            b.settle(
                h, MINER, &[], NOW + h, reward(h)
            ).unwrap();
        }

        assert_eq!(a, b);
    }

    #[test]
    fn settlement_29_conservation() {
        let (mut s, p, k) = funded();

        let tx = entry(&p, &k, UNIT, UNIT, 1);

        s.settle(
            2, MINER, &[tx],
            NOW + 1, reward(2) + UNIT
        ).unwrap();

        assert!(s.invariant());

        assert_eq!(
            s.ledger().total().unwrap(),
            s.issued()
        );
    }

    #[test]
    fn settlement_30_supply_schedule() {
        let mut s = fresh();

        for h in 1..=1000 {

            s.settle(
                h, MINER, &[], NOW + h, reward(h)
            ).unwrap();

            assert_eq!(
                s.issued(),
                crate::quantum_money::supply_at(h)
            );
        }

        assert_eq!(s.issued(), 50_000 * UNIT);

        println!("Monetary settlement: OK");
        println!("Verified fees: OK");
        println!("Atomic rejection: OK");
        println!("Historical funds: NOT USED");
        println!("Reward maturity: PENDING");
        println!("Proof of work integration: PENDING");
    }
}
#[path = "quantum_maturity.rs"]
pub(crate) mod quantum_maturity;
