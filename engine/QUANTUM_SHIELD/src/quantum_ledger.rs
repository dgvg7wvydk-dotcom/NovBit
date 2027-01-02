use std::collections::BTreeMap;

use crate::quantum::HybridPublicKey;

use crate::quantum_replay::{
    Id,
    ReplayRegistry,
};

use crate::quantum_transaction::{
    SignedTransaction,
    accept_authorization,
    MAX_SUPPLY,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuantumLedger {
    chain_id: Id,
    balances: BTreeMap<Id, u64>,
    replay: ReplayRegistry,
    issued: u64,
    fees: u64,
}

impl QuantumLedger {

    pub fn experimental(
        chain_id: Id,
        allocations: &[(Id, u64)]
    ) -> Result<Self, &'static str> {

        if chain_id == [0; 32] {
            return Err("invalid chain");
        }

        let mut balances = BTreeMap::new();
        let mut issued = 0u64;

        for &(owner, amount) in allocations {

            if owner == [0; 32] || amount == 0 {
                return Err("invalid allocation");
            }

            if balances.contains_key(&owner) {
                return Err("duplicate allocation");
            }

            issued = issued.checked_add(amount)
                .ok_or("supply overflow")?;

            if issued > MAX_SUPPLY {
                return Err("supply limit exceeded");
            }

            balances.insert(owner, amount);
        }

        Ok(Self {
            chain_id,
            balances,
            replay: ReplayRegistry::new(),
            issued,
            fees: 0,
        })
    }

    pub fn balance(&self, owner: &Id) -> u64 {
        self.balances.get(owner).copied().unwrap_or(0)
    }

    pub fn issued(&self) -> u64 {
        self.issued
    }

    pub fn fees(&self) -> u64 {
        self.fees
    }

    pub fn last_nonce(&self, owner: &Id) -> u64 {
        self.replay.last_nonce(owner)
    }

    pub fn accepted_count(&self) -> usize {
        self.replay.accepted_count()
    }

    pub fn total(&self) -> Result<u64, &'static str> {

        self.balances.values().try_fold(
            self.fees,
            |sum, amount| {
                sum.checked_add(*amount)
                    .ok_or("balance overflow")
            }
        )
    }

    pub fn invariant(&self) -> bool {

        self.issued <= MAX_SUPPLY &&
        self.total() == Ok(self.issued)
    }

    fn set_balance(&mut self, owner: Id, amount: u64) {

        if amount == 0 {
            self.balances.remove(&owner);
        } else {
            self.balances.insert(owner, amount);
        }
    }

    pub fn apply(
        &mut self,
        signed: &SignedTransaction,
        public: &HybridPublicKey,
        now: u64
    ) -> Result<Id, &'static str> {

        if !self.invariant() {
            return Err("invalid ledger state");
        }

        let tx = &signed.transaction;

        tx.canonical_bytes()?;

        let debit = tx.amount.checked_add(tx.fee)
            .ok_or("debit overflow")?;

        let remaining = self.balance(&tx.sender)
            .checked_sub(debit)
            .ok_or("insufficient funds")?;

        let mut candidate = self.clone();

        let id = accept_authorization(
            &mut candidate.replay,
            signed,
            public,
            &candidate.chain_id,
            now
        )?;

        candidate.set_balance(tx.sender, remaining);

        let credited = candidate.balance(&tx.recipient)
            .checked_add(tx.amount)
            .ok_or("credit overflow")?;

        candidate.set_balance(tx.recipient, credited);

        candidate.fees = candidate.fees
            .checked_add(tx.fee)
            .ok_or("fee overflow")?;

        if !candidate.invariant() {
            return Err("monetary conservation failed");
        }

        *self = candidate;

        Ok(id)
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::quantum::{
        generate_keys,
        key_id,
        HybridSecretKey,
    };

    use crate::quantum_replay::{NETWORK, VERSION};

    use crate::quantum_transaction::{
        Transaction,
        sign_transaction,
        UNIT,
    };

    const CHAIN: Id = [42; 32];
    const NOW: u64 = 100_000;

    struct Fixture {
        ledger: QuantumLedger,
        public: HybridPublicKey,
        secret: HybridSecretKey,
        recipient: HybridPublicKey,
        recipient_secret: HybridSecretKey,
    }

    fn fixture() -> Fixture {

        let (public, secret) =
            generate_keys().unwrap();

        let (recipient, recipient_secret) =
            generate_keys().unwrap();

        let ledger = QuantumLedger::experimental(
            CHAIN,
            &[(key_id(&public), 100 * UNIT)]
        ).unwrap();

        Fixture {
            ledger,
            public,
            secret,
            recipient,
            recipient_secret,
        }
    }

    fn transaction(
        f: &Fixture,
        amount: u64,
        fee: u64,
        nonce: u64
    ) -> SignedTransaction {

        sign_transaction(
            Transaction {
                network: NETWORK.to_vec(),
                version: VERSION,
                chain_id: CHAIN,
                sender: key_id(&f.public),
                recipient: key_id(&f.recipient),
                amount,
                fee,
                nonce,
                valid_from: NOW,
                expires_at: NOW + 600,
            },
            &f.public,
            &f.secret
        ).unwrap()
    }

    fn reject(f: &mut Fixture, tx: &SignedTransaction) {

        let before = f.ledger.clone();

        assert!(f.ledger.apply(
            tx, &f.public, NOW
        ).is_err());

        assert_eq!(f.ledger, before);
    }

    #[test]
    fn ledger_01_initial_supply() {
        let f = fixture();
        assert_eq!(f.ledger.issued(), 100 * UNIT);
        assert!(f.ledger.invariant());
    }

    #[test]
    fn ledger_02_valid_transfer() {
        let mut f = fixture();
        let tx = transaction(&f, 25 * UNIT, UNIT, 1);
        f.ledger.apply(&tx, &f.public, NOW).unwrap();

        assert_eq!(
            f.ledger.balance(&key_id(&f.public)),
            74 * UNIT
        );

        assert_eq!(
            f.ledger.balance(&key_id(&f.recipient)),
            25 * UNIT
        );

        assert_eq!(f.ledger.fees(), UNIT);
        assert_eq!(f.ledger.total(), Ok(100 * UNIT));
    }

    #[test]
    fn ledger_03_insufficient_funds() {
        let mut f = fixture();
        let tx = transaction(&f, 101 * UNIT, 0, 1);
        reject(&mut f, &tx);
    }

    #[test]
    fn ledger_04_insufficient_fee() {
        let mut f = fixture();
        let tx = transaction(&f, 100 * UNIT, 1, 1);
        reject(&mut f, &tx);
    }

    #[test]
    fn ledger_05_exact_balance() {
        let mut f = fixture();
        let tx = transaction(&f, 99 * UNIT, UNIT, 1);
        f.ledger.apply(&tx, &f.public, NOW).unwrap();
        assert_eq!(f.ledger.balance(&key_id(&f.public)), 0);
        assert!(f.ledger.invariant());
    }

    #[test]
    fn ledger_06_replay() {
        let mut f = fixture();
        let tx = transaction(&f, UNIT, 0, 1);
        f.ledger.apply(&tx, &f.public, NOW).unwrap();
        reject(&mut f, &tx);
    }

    #[test]
    fn ledger_07_double_spend() {
        let mut f = fixture();
        let a = transaction(&f, 70 * UNIT, 0, 1);
        let b = transaction(&f, 60 * UNIT, 0, 2);

        f.ledger.apply(&a, &f.public, NOW).unwrap();
        reject(&mut f, &b);
    }

    #[test]
    fn ledger_08_same_nonce() {
        let mut f = fixture();
        let a = transaction(&f, UNIT, 0, 1);
        let b = transaction(&f, 2 * UNIT, 0, 1);

        f.ledger.apply(&a, &f.public, NOW).unwrap();
        reject(&mut f, &b);
    }

    #[test]
    fn ledger_09_skipped_nonce() {
        let mut f = fixture();
        let tx = transaction(&f, UNIT, 0, 2);
        reject(&mut f, &tx);
    }

    #[test]
    fn ledger_10_sequential_transfers() {
        let mut f = fixture();

        for nonce in 1..=10 {
            let tx = transaction(&f, UNIT, 1, nonce);
            f.ledger.apply(&tx, &f.public, NOW).unwrap();
        }

        assert_eq!(f.ledger.accepted_count(), 10);
        assert_eq!(f.ledger.fees(), 10);
        assert!(f.ledger.invariant());
    }

    macro_rules! mutation_test {
        ($name:ident, $change:expr) => {
            #[test]
            fn $name() {
                let mut f = fixture();
                let mut tx = transaction(&f, UNIT, 0, 1);
                ($change)(&mut tx);
                reject(&mut f, &tx);
            }
        };
    }

    mutation_test!(
        ledger_11_classical_forgery,
        |tx: &mut SignedTransaction| {
            tx.authorization.signature.classical[0] ^= 1;
        }
    );

    mutation_test!(
        ledger_12_quantum_forgery,
        |tx: &mut SignedTransaction| {
            tx.authorization.signature.quantum[0] ^= 1;
        }
    );

    mutation_test!(
        ledger_13_modified_amount,
        |tx: &mut SignedTransaction| {
            tx.transaction.amount += 1;
        }
    );

    mutation_test!(
        ledger_14_modified_recipient,
        |tx: &mut SignedTransaction| {
            tx.transaction.recipient = [99; 32];
        }
    );

    mutation_test!(
        ledger_15_modified_fee,
        |tx: &mut SignedTransaction| {
            tx.transaction.fee += 1;
        }
    );

    mutation_test!(
        ledger_16_modified_chain,
        |tx: &mut SignedTransaction| {
            tx.transaction.chain_id = [99; 32];
        }
    );

    mutation_test!(
        ledger_17_zero_amount,
        |tx: &mut SignedTransaction| {
            tx.transaction.amount = 0;
        }
    );

    mutation_test!(
        ledger_18_overflow,
        |tx: &mut SignedTransaction| {
            tx.transaction.fee = u64::MAX;
        }
    );

    #[test]
    fn ledger_19_expired() {
        let mut f = fixture();
        let tx = transaction(&f, UNIT, 0, 1);
        let before = f.ledger.clone();

        assert!(f.ledger.apply(
            &tx, &f.public, NOW + 600
        ).is_err());

        assert_eq!(f.ledger, before);
    }

    #[test]
    fn ledger_20_future() {
        let mut f = fixture();
        let tx = transaction(&f, UNIT, 0, 1);
        let before = f.ledger.clone();

        assert!(f.ledger.apply(
            &tx, &f.public, NOW - 1
        ).is_err());

        assert_eq!(f.ledger, before);
    }

    #[test]
    fn ledger_21_wrong_owner() {
        let mut f = fixture();
        let tx = transaction(&f, UNIT, 0, 1);
        let before = f.ledger.clone();

        assert!(f.ledger.apply(
            &tx, &f.recipient, NOW
        ).is_err());

        assert_eq!(f.ledger, before);
    }

    #[test]
    fn ledger_22_invalid_then_valid() {
        let mut f = fixture();
        let bad = transaction(&f, 101 * UNIT, 0, 1);
        reject(&mut f, &bad);

        assert_eq!(
            f.ledger.last_nonce(&key_id(&f.public)),
            0
        );

        let good = transaction(&f, UNIT, 0, 1);
        f.ledger.apply(&good, &f.public, NOW).unwrap();
    }

    #[test]
    fn ledger_23_self_transfer() {
        let mut f = fixture();

        let mut tx =
            transaction(&f, 25 * UNIT, UNIT, 1).transaction;

        tx.recipient = key_id(&f.public);

        let signed = sign_transaction(
            tx, &f.public, &f.secret
        ).unwrap();

        f.ledger.apply(&signed, &f.public, NOW).unwrap();

        assert_eq!(
            f.ledger.balance(&key_id(&f.public)),
            99 * UNIT
        );

        assert_eq!(f.ledger.fees(), UNIT);
        assert!(f.ledger.invariant());
    }

    #[test]
    fn ledger_24_recipient_can_spend() {
        let mut f = fixture();
        let tx = transaction(&f, 25 * UNIT, 0, 1);

        f.ledger.apply(&tx, &f.public, NOW).unwrap();

        let mut back = tx.transaction.clone();
        back.sender = key_id(&f.recipient);
        back.recipient = key_id(&f.public);
        back.amount = 10 * UNIT;

        let signed = sign_transaction(
            back, &f.recipient, &f.recipient_secret
        ).unwrap();

        f.ledger.apply(&signed, &f.recipient, NOW).unwrap();

        assert_eq!(
            f.ledger.balance(&key_id(&f.public)),
            85 * UNIT
        );

        assert_eq!(
            f.ledger.balance(&key_id(&f.recipient)),
            15 * UNIT
        );

        assert!(f.ledger.invariant());
    }

    #[test]
    fn ledger_25_empty_ledger() {
        let l = QuantumLedger::experimental(CHAIN, &[]).unwrap();
        assert_eq!(l.issued(), 0);
        assert!(l.invariant());
    }

    #[test]
    fn ledger_26_duplicate_allocation() {
        assert!(QuantumLedger::experimental(
            CHAIN, &[([1; 32], 1), ([1; 32], 2)]
        ).is_err());
    }

    #[test]
    fn ledger_27_zero_owner() {
        assert!(QuantumLedger::experimental(
            CHAIN, &[([0; 32], 1)]
        ).is_err());
    }

    #[test]
    fn ledger_28_zero_allocation() {
        assert!(QuantumLedger::experimental(
            CHAIN, &[([1; 32], 0)]
        ).is_err());
    }

    #[test]
    fn ledger_29_supply_limit() {
        assert!(QuantumLedger::experimental(
            CHAIN, &[([1; 32], MAX_SUPPLY + 1)]
        ).is_err());
    }

    #[test]
    fn ledger_30_combined_supply_limit() {
        assert!(QuantumLedger::experimental(
            CHAIN, &[([1; 32], MAX_SUPPLY), ([2; 32], 1)]
        ).is_err());
    }

    #[test]
    fn ledger_31_maximum_supply() {
        let l = QuantumLedger::experimental(
            CHAIN, &[([1; 32], MAX_SUPPLY)]
        ).unwrap();

        assert_eq!(l.total(), Ok(MAX_SUPPLY));
        assert!(l.invariant());
    }

    #[test]
    fn ledger_32_invalid_chain() {
        assert!(QuantumLedger::experimental(
            [0; 32], &[]
        ).is_err());
    }

    #[test]
    fn ledger_33_unfunded_sender() {
        let mut f = fixture();

        f.ledger = QuantumLedger::experimental(
            CHAIN, &[]
        ).unwrap();

        let tx = transaction(&f, UNIT, 0, 1);
        reject(&mut f, &tx);
    }

    #[test]
    fn ledger_34_cross_chain() {
        let mut f = fixture();

        f.ledger = QuantumLedger::experimental(
            [99; 32],
            &[(key_id(&f.public), 100 * UNIT)]
        ).unwrap();

        let tx = transaction(&f, UNIT, 0, 1);
        reject(&mut f, &tx);
    }

    #[test]
    fn ledger_35_performance() {
        let mut f = fixture();
        let tx = transaction(&f, 25 * UNIT, UNIT, 1);

        let start = std::time::Instant::now();

        f.ledger.apply(&tx, &f.public, NOW).unwrap();

        println!(
            "Quantum ledger transfer: {:?}",
            start.elapsed()
        );

        assert!(f.ledger.invariant());

        println!("Monetary conservation: OK");
        println!("Hybrid authorization: OK");
        println!("Historical funds: NOT USED");
        println!("Quantum ledger prototype: OK");
    }
}
#[path = "quantum_ledger_persistence.rs"]
pub mod quantum_ledger_persistence;

#[path = "quantum_settlement.rs"]
pub(crate) mod quantum_settlement;
