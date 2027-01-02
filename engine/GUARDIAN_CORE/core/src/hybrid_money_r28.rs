use std::collections::{BTreeMap, BTreeSet};

use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use merlin::Transcript;

use crate::transaction_intent::{Id, MAX_SUPPLY, PROOF_SIZE};
use crate::hybrid_owner_r13::HybridOwner;
use crate::hybrid_transaction_r14::HybridOwnerView;
use crate::hybrid_signed_transaction_r17::{
    HybridPaymentOutput,
    HybridSignedTransaction,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MoneyError {
    InvalidContext,
    InvalidAuthorization,
    MissingInput,
    InvalidCommitment,
    InvalidProof,
    InvalidOutput,
    KnownOutput,
    DuplicateOutput,
    InvalidFee,
    ConservationFailed,
}

fn point(bytes: Id) -> Result<RistrettoPoint, MoneyError> {
    CompressedRistretto(bytes)
        .decompress()
        .ok_or(MoneyError::InvalidCommitment)
}

pub fn verify_hybrid_proofs(
    output: &HybridPaymentOutput,
) -> Result<(), MoneyError> {
    if output.lower_proof().len() != PROOF_SIZE
        || output.upper_proof().len() != PROOF_SIZE
    {
        return Err(MoneyError::InvalidProof);
    }

    let bytes = output.descriptor().commitment();
    let commitment = CompressedRistretto(bytes);
    let p = point(bytes)?;

    let lower = RangeProof::from_bytes(output.lower_proof())
        .map_err(|_| MoneyError::InvalidProof)?;

    let upper = RangeProof::from_bytes(output.upper_proof())
        .map_err(|_| MoneyError::InvalidProof)?;

    let bp = BulletproofGens::new(64, 1);
    let pc = PedersenGens::default();

    let mut lower_t = Transcript::new(b"NOVBIT-LOWER-V1");

    lower.verify_single(
        &bp, &pc, &mut lower_t, &commitment, 64
    ).map_err(|_| MoneyError::InvalidProof)?;

    let complement = (
        pc.commit(Scalar::from(MAX_SUPPLY), Scalar::ZERO) - p
    ).compress();

    let mut upper_t = Transcript::new(b"NOVBIT-UPPER-V1");

    upper.verify_single(
        &bp, &pc, &mut upper_t, &complement, 64
    ).map_err(|_| MoneyError::InvalidProof)?;

    Ok(())
}

fn verify_balance(
    inputs: &[Id],
    outputs: &[Id],
    fee: u64,
) -> Result<(), MoneyError> {
    if fee > MAX_SUPPLY {
        return Err(MoneyError::InvalidFee);
    }

    let mut balance = RistrettoPoint::identity();

    for input in inputs {
        balance += point(*input)?;
    }

    for output in outputs {
        balance -= point(*output)?;
    }

    balance -= PedersenGens::default()
        .commit(Scalar::from(fee), Scalar::ZERO);

    if balance != RistrettoPoint::identity() {
        return Err(MoneyError::ConservationFailed);
    }

    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridMoneyLedger {
    network: Id,
    checkpoint: Id,
    active: BTreeMap<Id, (HybridOwner, Id)>,
    known: BTreeSet<Id>,
}

impl HybridOwnerView for HybridMoneyLedger {
    fn owner_of(&self, id: &Id) -> Option<HybridOwner> {
        self.active.get(id).map(|record| record.0)
    }
}

impl HybridMoneyLedger {
    pub fn new(
        network: Id,
        checkpoint: Id,
    ) -> Result<Self, MoneyError> {
        if network == [0; 32] || checkpoint == [0; 32] {
            return Err(MoneyError::InvalidContext);
        }

        Ok(Self {
            network,
            checkpoint,
            active: BTreeMap::new(),
            known: BTreeSet::new(),
        })
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn contains(&self, id: &Id) -> bool {
        self.active.contains_key(id)
    }

    pub fn apply(
        &mut self,
        tx: &HybridSignedTransaction,
    ) -> Result<(), MoneyError> {
        tx.verify_authorization(
            self.network,
            self.checkpoint,
            self,
        ).map_err(|_| MoneyError::InvalidAuthorization)?;

        let intent = tx.intent();

        let mut inputs = Vec::new();

        for id in intent.inputs() {
            let record = self.active.get(id)
                .ok_or(MoneyError::MissingInput)?;

            inputs.push(record.1);
        }

        let records = intent.output_records()
            .map_err(|_| MoneyError::InvalidOutput)?;

        if records.len() != intent.outputs().len() {
            return Err(MoneyError::InvalidOutput);
        }

        let mut seen = BTreeSet::new();
        let mut outputs = Vec::new();
        let mut pending = Vec::new();

        for (record, output) in
            records.iter().zip(intent.outputs().iter())
        {
            if record.id == [0; 32] {
                return Err(MoneyError::InvalidOutput);
            }

            if self.known.contains(&record.id) {
                return Err(MoneyError::KnownOutput);
            }

            if !seen.insert(record.id) {
                return Err(MoneyError::DuplicateOutput);
            }

            verify_hybrid_proofs(output)?;

            let descriptor = output.descriptor();

            if descriptor.owner() != record.owner {
                return Err(MoneyError::InvalidOutput);
            }

            let commitment = descriptor.commitment();

            outputs.push(commitment);

            pending.push((
                record.id,
                (record.owner, commitment),
            ));
        }

        verify_balance(&inputs, &outputs, intent.fee())?;

        // No ledger mutation before successful validation.
        for id in intent.inputs() {
            self.active.remove(id);
        }

        for (id, record) in pending {
            self.known.insert(id);
            self.active.insert(id, record);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid_output_r16::CommittedOutput;

    fn commitment(amount: u64, blind: u64) -> Id {
        PedersenGens::default().commit(
            Scalar::from(amount),
            Scalar::from(blind),
        ).compress().to_bytes()
    }

    fn payment(amount: u64) -> HybridPaymentOutput {
        let bp = BulletproofGens::new(64, 1);
        let pc = PedersenGens::default();
        let blind = Scalar::from(42u64);

        let mut lower_t = Transcript::new(b"NOVBIT-LOWER-V1");
        let (lower, c) = RangeProof::prove_single(
            &bp, &pc, &mut lower_t, amount, &blind, 64
        ).unwrap();

        let mut upper_t = Transcript::new(b"NOVBIT-UPPER-V1");
        let (upper, _) = RangeProof::prove_single(
            &bp, &pc, &mut upper_t,
            MAX_SUPPLY - amount, &(-blind), 64
        ).unwrap();

        let owner = HybridOwner::from_identity([7; 32]).unwrap();

        let descriptor = CommittedOutput::new(
            owner, c.to_bytes()
        ).unwrap();

        HybridPaymentOutput::new(
            descriptor, lower.to_bytes(), upper.to_bytes()
        ).unwrap()
    }

    #[test]
    fn valid_balance() {
        assert!(verify_balance(
            &[commitment(100, 30)],
            &[commitment(30, 10), commitment(69, 20)],
            1
        ).is_ok());
    }

    #[test]
    fn inflation_rejected() {
        assert_eq!(verify_balance(
            &[commitment(100, 30)],
            &[commitment(101, 30)],
            0
        ), Err(MoneyError::ConservationFailed));
    }

    #[test]
    fn wrong_fee_rejected() {
        assert!(verify_balance(
            &[commitment(100, 30)],
            &[commitment(99, 30)],
            2
        ).is_err());
    }

    #[test]
    fn wrong_blind_rejected() {
        assert!(verify_balance(
            &[commitment(100, 30)],
            &[commitment(100, 31)],
            0
        ).is_err());
    }

    #[test]
    fn unexplained_burn_rejected() {
        assert!(verify_balance(
            &[commitment(100, 30)],
            &[commitment(90, 30)],
            0
        ).is_err());
    }

    #[test]
    fn multiple_inputs() {
        assert!(verify_balance(
            &[commitment(50, 10), commitment(50, 20)],
            &[commitment(99, 30)],
            1
        ).is_ok());
    }

    #[test]
    fn invalid_commitment_rejected() {
        assert!(point([255; 32]).is_err());
    }

    #[test]
    fn valid_real_proofs() {
        assert!(verify_hybrid_proofs(&payment(100)).is_ok());
    }

    #[test]
    fn maximum_amount_proofs() {
        assert!(verify_hybrid_proofs(&payment(MAX_SUPPLY)).is_ok());
    }

    #[test]
    fn tampered_lower_proof() {
        let p = payment(100);
        let mut lower = p.lower_proof().to_vec();
        lower[100] ^= 1;

        let bad = HybridPaymentOutput::new(
            p.descriptor(), lower, p.upper_proof().to_vec()
        ).unwrap();

        assert!(verify_hybrid_proofs(&bad).is_err());
    }

    #[test]
    fn tampered_upper_proof() {
        let p = payment(100);
        let mut upper = p.upper_proof().to_vec();
        upper[100] ^= 1;

        let bad = HybridPaymentOutput::new(
            p.descriptor(), p.lower_proof().to_vec(), upper
        ).unwrap();

        assert!(verify_hybrid_proofs(&bad).is_err());
    }

    #[test]
    fn invalid_context_rejected() {
        assert!(HybridMoneyLedger::new([0; 32], [1; 32]).is_err());
        assert!(HybridMoneyLedger::new([1; 32], [0; 32]).is_err());
    }

    #[test]
    fn empty_ledger() {
        let ledger = HybridMoneyLedger::new([1; 32], [2; 32]).unwrap();
        assert_eq!(ledger.active_count(), 0);
        assert!(!ledger.contains(&[3; 32]));
    }
}

#[cfg(test)]
mod payments_r30 {

    #[test]
    fn r31_batch_empty() {
        let mut state = ledger();
        let before = state.clone();

        assert_eq!(state.apply_batch_r31(&[]), Ok(0));
        assert_eq!(state, before);
    }

    #[test]
    fn r31_batch_single_payment() {
        let mut state = ledger();
        let tx = fixture([1; 32], 99, 1, &mut state);

        assert_eq!(state.apply_batch_r31(&[tx]), Ok(1));
        assert!(!state.contains(&[1; 32]));
        assert_eq!(state.active_count(), 1);
    }

    #[test]
    fn r31_batch_two_payments() {
        let mut state = ledger();

        let first = fixture([1; 32], 99, 1, &mut state);
        let second = fixture([2; 32], 98, 2, &mut state);

        assert_eq!(
            state.apply_batch_r31(&[first, second]),
            Ok(3)
        );

        assert_eq!(state.active_count(), 2);
        assert_eq!(state.known.len(), 4);
    }

    #[test]
    fn r31_batch_inflation_rollback() {
        let mut state = ledger();

        let first = fixture([1; 32], 99, 1, &mut state);
        let invalid = fixture([2; 32], 101, 0, &mut state);

        let before = state.clone();

        assert_eq!(
            state.apply_batch_r31(&[first, invalid]),
            Err(MoneyError::ConservationFailed)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn r31_batch_replay_rollback() {
        let mut state = ledger();
        let tx = fixture([1; 32], 99, 1, &mut state);

        assert_eq!(
            state.apply_batch_r31(
                std::slice::from_ref(&tx)
            ),
            Ok(1)
        );

        let independent = fixture(
            [2; 32], 98, 2, &mut state
        );

        let before = state.clone();

        let mut control = before.clone();

        assert_eq!(
            control.apply_batch_r31(
                std::slice::from_ref(&independent)
            ),
            Ok(2)
        );

        assert!(state.apply_batch_r31(
            &[independent, tx]
        ).is_err());

        assert_eq!(state, before);
    }

    #[test]
    fn r31_batch_capacity_rejected() {
        let mut state = ledger();
        let tx = fixture([1; 32], 99, 1, &mut state);

        let before = state.clone();

        let mut transactions = Vec::new();

        transactions.push(tx);

        for _ in 0..crate::block::MAX_TRANSACTIONS {
            let mut temporary = ledger();

            transactions.push(
                fixture([1; 32], 99, 1, &mut temporary)
            );
        }

        assert_eq!(
            transactions.len(),
            crate::block::MAX_TRANSACTIONS + 1
        );

        assert!(state.apply_batch_r31(
            &transactions
        ).is_err());

        assert_eq!(state, before);
    }

    use super::*;
    use std::sync::{Arc, Mutex, Barrier};
    use std::thread;

    use crate::hybrid_output_r16::CommittedOutput;
    use crate::hybrid_signed_transaction_r17::HybridIntent;

    use novbit_quantum_shield::quantum::generate_keys;
    use novbit_quantum_shield::hybrid_owner_r3::{
        SpendContext, authorize_spend,
    };

    const NETWORK: Id = [90; 32];
    const CHECKPOINT: Id = [91; 32];

    fn payment(
        owner: HybridOwner,
        amount: u64,
        blind: Scalar,
    ) -> HybridPaymentOutput {
        let bp = BulletproofGens::new(64, 1);
        let pc = PedersenGens::default();

        let mut lower_t = Transcript::new(b"NOVBIT-LOWER-V1");

        let (lower, commitment) = RangeProof::prove_single(
            &bp, &pc, &mut lower_t,
            amount, &blind, 64,
        ).unwrap();

        let mut upper_t = Transcript::new(b"NOVBIT-UPPER-V1");

        let (upper, _) = RangeProof::prove_single(
            &bp, &pc, &mut upper_t,
            MAX_SUPPLY - amount, &(-blind), 64,
        ).unwrap();

        HybridPaymentOutput::new(
            CommittedOutput::new(
                owner, commitment.to_bytes()
            ).unwrap(),
            lower.to_bytes(),
            upper.to_bytes(),
        ).unwrap()
    }

    // Test-only funding. No production issuance.
    fn fund(
        ledger: &mut HybridMoneyLedger,
        id: Id,
        output: &HybridPaymentOutput,
    ) {
        verify_hybrid_proofs(output).unwrap();

        assert_ne!(id, [0; 32]);
        assert!(ledger.known.insert(id));

        let descriptor = output.descriptor();

        assert!(ledger.active.insert(
            id,
            (descriptor.owner(), descriptor.commitment())
        ).is_none());
    }

    fn fixture(
        input: Id,
        amount: u64,
        fee: u64,
        ledger: &mut HybridMoneyLedger,
    ) -> HybridSignedTransaction {
        let (alice_public, alice_secret) =
            generate_keys().unwrap();

        let (bob_public, _) =
            generate_keys().unwrap();

        let alice =
            HybridOwner::from_public_key(&alice_public).unwrap();

        let bob =
            HybridOwner::from_public_key(&bob_public).unwrap();

        let blind = Scalar::from(42u64);

        fund(
            ledger,
            input,
            &payment(alice, 100, blind),
        );

        let intent = HybridIntent::new(
            NETWORK,
            CHECKPOINT,
            vec![input],
            vec![payment(bob, amount, blind)],
            fee,
        ).unwrap();

        let context = SpendContext {
            network: NETWORK,
            checkpoint: CHECKPOINT,
            transaction: intent.intent_id().unwrap(),
            input,
            owner: alice.identity(),
        };

        let authorization = authorize_spend(
            &context,
            &alice_public,
            &alice_secret,
        ).unwrap();

        HybridSignedTransaction::new(
            intent, vec![authorization]
        ).unwrap()
    }

    fn ledger() -> HybridMoneyLedger {
        HybridMoneyLedger::new(
            NETWORK, CHECKPOINT
        ).unwrap()
    }

    #[test]
    fn complete_hybrid_payment() {
        let mut state = ledger();

        let tx = fixture([1; 32], 99, 1, &mut state);

        let records = tx.intent().output_records().unwrap();

        state.apply(&tx).unwrap();

        assert!(!state.contains(&[1; 32]));
        assert!(state.contains(&records[0].id));
        assert_eq!(state.active_count(), 1);
        assert_eq!(state.known.len(), 2);
    }

    #[test]
    fn replay_rejected_without_mutation() {
        let mut state = ledger();

        let tx = fixture([1; 32], 99, 1, &mut state);

        state.apply(&tx).unwrap();

        let before = state.clone();

        assert!(state.apply(&tx).is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn signed_inflation_rejected() {
        let mut state = ledger();

        let tx = fixture([1; 32], 101, 0, &mut state);

        let before = state.clone();

        assert_eq!(
            state.apply(&tx),
            Err(MoneyError::ConservationFailed)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn signed_wrong_fee_rejected() {
        let mut state = ledger();

        let tx = fixture([1; 32], 99, 2, &mut state);

        let before = state.clone();

        assert_eq!(
            state.apply(&tx),
            Err(MoneyError::ConservationFailed)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn two_independent_payments() {
        let mut state = ledger();

        let first = fixture([1; 32], 99, 1, &mut state);
        let second = fixture([2; 32], 98, 2, &mut state);

        state.apply(&first).unwrap();
        state.apply(&second).unwrap();

        assert_eq!(state.active_count(), 2);
        assert_eq!(state.known.len(), 4);
    }

    #[test]
    fn simultaneous_independent_payments() {
        let mut state = ledger();

        let first = fixture([1; 32], 99, 1, &mut state);
        let second = fixture([2; 32], 98, 2, &mut state);

        let shared = Arc::new(Mutex::new(state));
        let barrier = Arc::new(Barrier::new(2));

        let mut workers = Vec::new();

        for tx in [first, second] {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);

            workers.push(thread::spawn(move || {
                barrier.wait();
                shared.lock().unwrap().apply(&tx).is_ok()
            }));
        }

        for worker in workers {
            assert!(worker.join().unwrap());
        }

        let final_state = shared.lock().unwrap();

        assert_eq!(final_state.active_count(), 2);
        assert_eq!(final_state.known.len(), 4);
    }

    #[test]
    fn simultaneous_replay_only_one_accepted() {
        let mut state = ledger();

        let tx = fixture([1; 32], 99, 1, &mut state);

        let shared = Arc::new(Mutex::new(state));
        let barrier = Arc::new(Barrier::new(2));
        let tx = Arc::new(tx);

        let mut workers = Vec::new();

        for _ in 0..2 {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            let tx = Arc::clone(&tx);

            workers.push(thread::spawn(move || {
                barrier.wait();
                shared.lock().unwrap().apply(&tx).is_ok()
            }));
        }

        let accepted: usize = workers.into_iter()
            .map(|worker| worker.join().unwrap() as usize)
            .sum();

        assert_eq!(accepted, 1);

        let final_state = shared.lock().unwrap();

        assert_eq!(final_state.active_count(), 1);
        assert_eq!(final_state.known.len(), 2);
    }

    #[test]
    fn simultaneous_conflicting_payments() {
        let mut state = ledger();

        let (public, secret) = generate_keys().unwrap();
        let owner = HybridOwner::from_public_key(&public).unwrap();
        let blind = Scalar::from(42u64);
        let input = [3; 32];

        fund(
            &mut state,
            input,
            &payment(owner, 100, blind),
        );

        let mut transactions = Vec::new();

        for fee in [1u64, 2u64] {
            let intent = HybridIntent::new(
                NETWORK,
                CHECKPOINT,
                vec![input],
                vec![payment(owner, 100 - fee, blind)],
                fee,
            ).unwrap();

            let context = SpendContext {
                network: NETWORK,
                checkpoint: CHECKPOINT,
                transaction: intent.intent_id().unwrap(),
                input,
                owner: owner.identity(),
            };

            let authorization = authorize_spend(
                &context, &public, &secret
            ).unwrap();

            transactions.push(
                HybridSignedTransaction::new(
                    intent, vec![authorization]
                ).unwrap()
            );
        }

        let shared = Arc::new(Mutex::new(state));
        let barrier = Arc::new(Barrier::new(2));

        let mut workers = Vec::new();

        for tx in transactions {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);

            workers.push(thread::spawn(move || {
                barrier.wait();
                shared.lock().unwrap().apply(&tx).is_ok()
            }));
        }

        let accepted: usize = workers.into_iter()
            .map(|worker| worker.join().unwrap() as usize)
            .sum();

        assert_eq!(accepted, 1);

        let final_state = shared.lock().unwrap();

        assert!(!final_state.contains(&input));
        assert_eq!(final_state.active_count(), 1);
        assert_eq!(final_state.known.len(), 2);
    }
}

impl HybridMoneyLedger {
    // Experimental atomic batch validation.
    // No issuance, mining or public consensus activation.
    pub fn apply_batch_r31(
        &mut self,
        transactions: &[HybridSignedTransaction],
    ) -> Result<u64, MoneyError> {
        if transactions.len() > crate::block::MAX_TRANSACTIONS {
            return Err(MoneyError::InvalidContext);
        }

        let mut candidate = self.clone();
        let mut fees = 0u64;

        for tx in transactions {
            fees = fees
                .checked_add(tx.intent().fee())
                .ok_or(MoneyError::InvalidFee)?;

            if fees > MAX_SUPPLY {
                return Err(MoneyError::InvalidFee);
            }

            candidate.apply(tx)?;
        }

        *self = candidate;
        Ok(fees)
    }
}


// R32B1: experimental coinbase commitment validation.
// No ledger mutation or public consensus activation.

fn verify_reward_commitment_r32(
    height: u64,
    verified_fees: u64,
    commitment: Id,
    blind: Scalar,
) -> Result<(), MoneyError> {
    let amount = crate::money::allowed_coinbase(
        height,
        verified_fees,
    ).map_err(|_| MoneyError::InvalidContext)?;

    if amount == 0 {
        return Err(MoneyError::InvalidOutput);
    }

    let actual = point(commitment)?;

    let expected = PedersenGens::default()
        .commit(Scalar::from(amount), blind);

    if actual != expected {
        return Err(MoneyError::ConservationFailed);
    }

    Ok(())
}

#[cfg(test)]
mod rewards_r32b1 {
    use super::*;

    const UNIT: u64 = 100_000_000;

    fn commitment(amount: u64) -> Id {
        PedersenGens::default()
            .commit(
                Scalar::from(amount),
                Scalar::from(42u64),
            )
            .compress()
            .to_bytes()
    }

    fn check(
        height: u64,
        fees: u64,
        amount: u64,
    ) -> Result<(), MoneyError> {
        verify_reward_commitment_r32(
            height,
            fees,
            commitment(amount),
            Scalar::from(42u64),
        )
    }

    #[test]
    fn r32b1_valid_reward() {
        assert_eq!(
            check(94, 0, 50 * UNIT),
            Ok(())
        );
    }

    #[test]
    fn r32b1_excessive_reward() {
        assert_eq!(
            check(94, 0, 50 * UNIT + 1),
            Err(MoneyError::ConservationFailed)
        );
    }

    #[test]
    fn r32b1_insufficient_reward() {
        assert_eq!(
            check(94, 0, 50 * UNIT - 1),
            Err(MoneyError::ConservationFailed)
        );
    }

    #[test]
    fn r32b1_reward_with_fees() {
        assert_eq!(
            check(94, UNIT, 51 * UNIT),
            Ok(())
        );

        assert_eq!(
            check(94, 0, 51 * UNIT),
            Err(MoneyError::ConservationFailed)
        );
    }

    #[test]
    fn r32b1_halving() {
        assert_eq!(
            check(209_999, 0, 50 * UNIT),
            Ok(())
        );

        assert_eq!(
            check(210_000, 0, 25 * UNIT),
            Ok(())
        );

        assert_eq!(
            check(210_000, 0, 50 * UNIT),
            Err(MoneyError::ConservationFailed)
        );
    }

    #[test]
    fn r32b1_genesis_rejected() {
        assert_eq!(
            check(0, 0, 50 * UNIT),
            Err(MoneyError::InvalidContext)
        );
    }

    #[test]
    fn r32b1_wrong_blinding() {
        assert_eq!(
            verify_reward_commitment_r32(
                94,
                0,
                commitment(50 * UNIT),
                Scalar::from(43u64),
            ),
            Err(MoneyError::ConservationFailed)
        );
    }

    #[test]
    fn r32b1_end_of_issuance() {
        assert_eq!(
            check(6_930_000, 0, 0),
            Err(MoneyError::InvalidOutput)
        );

        assert_eq!(
            check(6_930_000, UNIT, UNIT),
            Ok(())
        );
    }
}


// R32B2: experimental reward maturity registry.
// No public consensus activation.

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RewardMaturityR32 {
    created: BTreeMap<Id, u64>,
    known: BTreeSet<Id>,
}

impl RewardMaturityR32 {
    fn register(
        &mut self,
        id: Id,
        height: u64,
    ) -> Result<(), MoneyError> {
        if id == [0; 32] || height == 0 {
            return Err(MoneyError::InvalidContext);
        }

        if self.known.contains(&id) {
            return Err(MoneyError::KnownOutput);
        }

        self.known.insert(id);
        self.created.insert(id, height);

        Ok(())
    }

    fn verify_spend(
        &self,
        id: &Id,
        height: u64,
    ) -> Result<(), MoneyError> {
        if let Some(created) = self.created.get(id) {
            if !crate::money::is_mature(*created, height) {
                return Err(MoneyError::InvalidContext);
            }
        }

        Ok(())
    }

    fn consume(
        &mut self,
        id: &Id,
        height: u64,
    ) -> Result<(), MoneyError> {
        self.verify_spend(id, height)?;
        self.created.remove(id);
        Ok(())
    }
}

#[cfg(test)]
mod maturity_r32b2 {
    use super::*;

    fn registry() -> RewardMaturityR32 {
        let mut state = RewardMaturityR32::default();
        state.register([1; 32], 94).unwrap();
        state
    }

    #[test]
    fn r32b2_same_block_rejected() {
        assert!(registry().verify_spend(&[1; 32], 94).is_err());
    }

    #[test]
    fn r32b2_99_blocks_rejected() {
        assert!(registry().verify_spend(&[1; 32], 193).is_err());
    }

    #[test]
    fn r32b2_100_blocks_accepted() {
        assert_eq!(
            registry().verify_spend(&[1; 32], 194),
            Ok(())
        );
    }

    #[test]
    fn r32b2_101_blocks_accepted() {
        assert_eq!(
            registry().verify_spend(&[1; 32], 195),
            Ok(())
        );
    }

    #[test]
    fn r32b2_previous_height_rejected() {
        assert!(registry().verify_spend(&[1; 32], 93).is_err());
    }

    #[test]
    fn r32b2_duplicate_reward_rejected() {
        let mut state = registry();
        let before = state.clone();

        assert_eq!(
            state.register([1; 32], 95),
            Err(MoneyError::KnownOutput)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn r32b2_immature_rollback() {
        let mut state = registry();
        let before = state.clone();

        assert!(state.consume(&[1; 32], 193).is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn r32b2_consumed_reward_not_reissued() {
        let mut state = registry();

        state.consume(&[1; 32], 194).unwrap();

        assert!(!state.created.contains_key(&[1; 32]));

        assert_eq!(
            state.register([1; 32], 195),
            Err(MoneyError::KnownOutput)
        );
    }

    #[test]
    fn r32b2_invalid_registration() {
        let mut state = RewardMaturityR32::default();
        let before = state.clone();

        assert!(state.register([0; 32], 94).is_err());
        assert!(state.register([1; 32], 0).is_err());

        assert_eq!(state, before);
    }

    #[test]
    fn r32b2_regular_output_unrestricted() {
        assert_eq!(
            registry().verify_spend(&[2; 32], 94),
            Ok(())
        );
    }
}



// R32B3: isolated experimental monetary settlement.
// No historical funds imported.
// No public consensus activation.

#[derive(Clone, Debug, PartialEq, Eq)]
struct HybridSettlementR32 {
    ledger: HybridMoneyLedger,
    maturity: RewardMaturityR32,
    continuity: HybridContinuityR32D1,
    height: u64,
    issued: u64,
}

impl HybridSettlementR32 {
    fn new(
        network: Id,
        checkpoint: Id,
        initial_parent: Id,
    ) -> Result<Self, MoneyError> {
        Ok(Self {
            ledger: HybridMoneyLedger::new(
                network, checkpoint
            )?,
            maturity: RewardMaturityR32::default(),
            continuity: HybridContinuityR32D1::new(network, checkpoint, initial_parent)?,
            height: 0,
            issued: 0,
        })
    }

    fn settle(
        &mut self,
        parent: Id,
        height: u64,
        transactions: &[HybridSignedTransaction],
        reward_output: Option<(Id, &HybridPaymentOutput, Scalar)>,
    ) -> Result<(), MoneyError> {

        self.continuity.verify_parent(parent, height)?;
        if self.continuity.height != self.height {
            return Err(MoneyError::InvalidContext);
        }

        let next_height = self.height
            .checked_add(1)
            .ok_or(MoneyError::InvalidContext)?;

        if height != next_height {
            return Err(MoneyError::InvalidContext);
        }

        if transactions.len() > crate::block::MAX_TRANSACTIONS {
            return Err(MoneyError::InvalidContext);
        }

        if self.issued != crate::money::supply_at(self.height) {
            return Err(MoneyError::ConservationFailed);
        }

        let mut candidate = self.clone();
        let mut fees = 0u64;

        for tx in transactions {
            for id in tx.intent().inputs() {
                candidate.maturity.verify_spend(id, height)?;
            }

            candidate.ledger.apply(tx)?;

            fees = fees.checked_add(tx.intent().fee())
                .ok_or(MoneyError::InvalidFee)?;

            if fees > self.issued {
                return Err(MoneyError::InvalidFee);
            }

            for id in tx.intent().inputs() {
                candidate.maturity.consume(id, height)?;
            }
        }

        let allowed = crate::money::allowed_coinbase(
            height, fees
        ).map_err(|_| MoneyError::InvalidContext)?;

        match reward_output {
            Some((id, output, blind)) => {
                if id == [0; 32] || allowed == 0 {
                    return Err(MoneyError::InvalidOutput);
                }

                if candidate.ledger.known.contains(&id) {
                    return Err(MoneyError::KnownOutput);
                }

                verify_hybrid_proofs(output)?;

                let descriptor = output.descriptor();

                verify_reward_id_r32(
                    id,
                    self.ledger.network,
                    parent,
                    height,
                    &descriptor,
                )?;

                verify_reward_commitment_r32(
                    height,
                    fees,
                    descriptor.commitment(),
                    blind,
                )?;

                candidate.maturity.register(id, height)?;

                candidate.ledger.known.insert(id);

                candidate.ledger.active.insert(
                    id,
                    (
                        descriptor.owner(),
                        descriptor.commitment(),
                    ),
                );
            }

            None => {
                if allowed != 0 {
                    return Err(MoneyError::InvalidOutput);
                }
            }
        }

        let next_issued = self.issued
            .checked_add(crate::money::reward(height))
            .ok_or(MoneyError::ConservationFailed)?;

        if next_issued > MAX_SUPPLY
            || next_issued != crate::money::supply_at(height)
        {
            return Err(MoneyError::ConservationFailed);
        }

        let mut ids = Vec::with_capacity(transactions.len());
        for tx in transactions {
            ids.push(tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)?);
        }
        let transition = transition_id_r32d2(
            self.ledger.network, self.ledger.checkpoint, parent, height,
            &ids, reward_output.map(|(id, _, _)| id),
        );
        candidate.continuity.advance(parent, height, transition)?;
        candidate.height = height;
        candidate.issued = next_issued;

        *self = candidate;

        Ok(())
    }
}

#[cfg(test)]
mod settlement_r32b3 {
    use super::*;
    use crate::hybrid_output_r16::CommittedOutput;

    const UNIT: u64 = 100_000_000;

    fn fresh() -> HybridSettlementR32 {
        HybridSettlementR32::new(
            [90; 32], [91; 32], [92; 32]
        ).unwrap()
    }

    fn reward_output(amount: u64) -> HybridPaymentOutput {
        let bp = BulletproofGens::new(64, 1);
        let pc = PedersenGens::default();
        let blind = Scalar::from(42u64);

        let mut lower_t = Transcript::new(b"NOVBIT-LOWER-V1");

        let (lower, commitment) = RangeProof::prove_single(
            &bp, &pc, &mut lower_t,
            amount, &blind, 64
        ).unwrap();

        let mut upper_t = Transcript::new(b"NOVBIT-UPPER-V1");

        let (upper, _) = RangeProof::prove_single(
            &bp, &pc, &mut upper_t,
            MAX_SUPPLY - amount, &(-blind), 64
        ).unwrap();

        let owner = HybridOwner::from_identity(
            [7; 32]
        ).unwrap();

        HybridPaymentOutput::new(
            CommittedOutput::new(
                owner, commitment.to_bytes()
            ).unwrap(),
            lower.to_bytes(),
            upper.to_bytes(),
        ).unwrap()
    }

    #[test]
    fn r32b3_empty_initial_state() {
        let state = fresh();

        assert_eq!(state.height, 0);
        assert_eq!(state.issued, 0);
        assert_eq!(state.ledger.active_count(), 0);
    }

    #[test]
    fn r32b3_first_reward() {
        let mut state = fresh();
        let output = reward_output(50 * UNIT);

        state.settle([92; 32], 1, &[],
            Some((test_reward_id_r32b5c(1, &output), &output, Scalar::from(42u64)))
        ).unwrap();

        assert_eq!(state.height, 1);
        assert_eq!(state.issued, 50 * UNIT);
        assert!(state.ledger.contains(&test_reward_id_r32b5c(1, &output)));

        assert_eq!(
            state.maturity.created.get(&test_reward_id_r32b5c(1, &output)),
            Some(&1)
        );
    }

    #[test]
    fn r32b3_missing_reward_rollback() {
        let mut state = fresh();
        let before = state.clone();

        assert!(state.settle([92; 32], 1, &[], None).is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn r32b3_wrong_height_rollback() {
        let mut state = fresh();
        let before = state.clone();

        assert!(state.settle(state.continuity.tip, 2, &[], None).is_err());
        assert_eq!(state, before);
    }

    #[test]
    fn r32b3_excess_reward_rollback() {
        let mut state = fresh();
        let before = state.clone();

        let output = reward_output(50 * UNIT + 1);

        assert_eq!(
            state.settle([92; 32], 1, &[],
                Some((test_reward_id_r32b5c(1, &output), &output, Scalar::from(42u64)))
            ),
            Err(MoneyError::ConservationFailed)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn r32b3_duplicate_reward_rollback() {
        let mut state = fresh();
        let output = reward_output(50 * UNIT);

        state.settle([92; 32], 1, &[],
            Some((test_reward_id_r32b5c(1, &output), &output, Scalar::from(42u64)))
        ).unwrap();

        let before = state.clone();

        assert_eq!(
            state.settle(state.continuity.tip, 2, &[],
                Some((test_reward_id_r32b5c(1, &output), &output, Scalar::from(42u64)))
            ),
            Err(MoneyError::KnownOutput)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn r32b3_two_rewards_accounting() {
        let mut state = fresh();
        let output = reward_output(50 * UNIT);

        for height in 1u64..=2 {
            state.settle(state.continuity.tip, height, &[],
                Some((
                    canonical_reward_id_r32(state.ledger.network, state.continuity.tip, height, &output.descriptor()).unwrap(),
                    &output,
                    Scalar::from(42u64)
                ))
            ).unwrap();
        }

        assert_eq!(state.height, 2);
        assert_eq!(state.continuity.height, 2);
        assert_ne!(state.continuity.tip, [92; 32]);
        assert_eq!(state.issued, 100 * UNIT);
        assert_eq!(state.ledger.active_count(), 2);
    }

    #[test]
    fn r32b3_reward_maturity_registered() {
        let mut state = fresh();
        let output = reward_output(50 * UNIT);

        state.settle([92; 32], 1, &[],
            Some((test_reward_id_r32b5c(1, &output), &output, Scalar::from(42u64)))
        ).unwrap();

        assert!(state.maturity.verify_spend(
            &test_reward_id_r32b5c(1, &output), 100
        ).is_err());

        assert_eq!(
            state.maturity.verify_spend(&test_reward_id_r32b5c(1, &output), 101),
            Ok(())
        );
    }
}



// R32B4: signed reward spending integration tests.
// Experimental test network only.

#[cfg(test)]
mod settlement_r32b4 {
    use super::*;
    use crate::hybrid_output_r16::CommittedOutput;
    use crate::hybrid_signed_transaction_r17::HybridIntent;

    use novbit_quantum_shield::quantum::generate_keys;

    use novbit_quantum_shield::hybrid_owner_r3::{
        SpendContext, authorize_spend,
    };

    const NETWORK: Id = [90; 32];
    const CHECKPOINT: Id = [91; 32];

    const UNIT: u64 = 100_000_000;
    const REWARD: u64 = 50 * UNIT;

    fn blind() -> Scalar {
        Scalar::from(42u64)
    }

    fn payment(
        owner: HybridOwner,
        amount: u64,
    ) -> HybridPaymentOutput {
        let bp = BulletproofGens::new(64, 1);
        let pc = PedersenGens::default();

        let mut lower_t =
            Transcript::new(b"NOVBIT-LOWER-V1");

        let (lower, commitment) =
            RangeProof::prove_single(
                &bp, &pc, &mut lower_t,
                amount, &blind(), 64
            ).unwrap();

        let mut upper_t =
            Transcript::new(b"NOVBIT-UPPER-V1");

        let (upper, _) =
            RangeProof::prove_single(
                &bp, &pc, &mut upper_t,
                MAX_SUPPLY - amount,
                &(-blind()), 64
            ).unwrap();

        HybridPaymentOutput::new(
            CommittedOutput::new(
                owner,
                commitment.to_bytes(),
            ).unwrap(),
            lower.to_bytes(),
            upper.to_bytes(),
        ).unwrap()
    }

    fn fixture(
        height: u64,
        corruption: u8,
        declared_fee: u64,
    ) -> (
        HybridSettlementR32,
        HybridSignedTransaction,
        HybridPaymentOutput,
        Id,
    ) {
        let (public, secret) =
            generate_keys().unwrap();

        let (recipient_public, _) =
            generate_keys().unwrap();

        let owner =
            HybridOwner::from_public_key(
                &public
            ).unwrap();

        let recipient =
            HybridOwner::from_public_key(
                &recipient_public
            ).unwrap();

        let mut state =
            HybridSettlementR32::new(
                NETWORK, CHECKPOINT, [92; 32]
            ).unwrap();

        let original = payment(owner, REWARD);
        let input = test_reward_id_r32b5c(1, &original);

        state.settle([92; 32], 1, &[],
            Some((input, &original, blind()))
        ).unwrap();

        // Build consecutive experimental blocks.
        // Reuse proof fixture to limit test cost.
        for h in 2..=height {
            state.settle(state.continuity.tip, h, &[],
                Some((
                    canonical_reward_id_r32(state.ledger.network, state.continuity.tip, h, &original.descriptor()).unwrap(),
                    &original,
                    blind()
                ))
            ).unwrap();
        }

        let intent = HybridIntent::new(
            NETWORK,
            CHECKPOINT,
            vec![input],
            vec![payment(
                recipient,
                REWARD - UNIT
            )],
            declared_fee,
        ).unwrap();

        let context = SpendContext {
            network: NETWORK,
            checkpoint: CHECKPOINT,
            transaction: intent.intent_id().unwrap(),
            input: input,
            owner: owner.identity(),
        };

        let mut authorization = authorize_spend(
            &context,
            &public,
            &secret,
        ).unwrap();

        if corruption == 1 {
            authorization.signature.classical[0] ^= 1;
        }

        if corruption == 2 {
            authorization.signature.quantum[0] ^= 1;
        }

        let tx = HybridSignedTransaction::new(
            intent,
            vec![authorization],
        ).unwrap();

        let miner = payment(owner, REWARD + UNIT);

        (state, tx, miner, input)
    }

    #[test]
    fn r32b4_immature_signed_spend() {
        let (mut state, tx, miner, input) =
            fixture(99, 0, UNIT);

        let before = state.clone();

        assert_eq!(
            state.settle(state.continuity.tip, 100, &[tx],
                Some((canonical_reward_id_r32(state.ledger.network, state.continuity.tip, 100, &miner.descriptor()).unwrap(), &miner, blind()))
            ),
            Err(MoneyError::InvalidContext)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn r32b4_mature_signed_spend_and_fee() {
        let (mut state, tx, miner, input) =
            fixture(100, 0, UNIT);
        let reward_id = canonical_reward_id_r32(state.ledger.network, state.continuity.tip, 101, &miner.descriptor()).unwrap();

        let records =
            tx.intent().output_records().unwrap();

        let issued = state.issued;

        state.settle(state.continuity.tip, 101, &[tx],
            Some((reward_id, &miner, blind()))
        ).unwrap();

        assert_eq!(state.height, 101);
        assert_eq!(state.issued, issued + REWARD);

        assert!(!state.ledger.contains(&input));
        assert!(state.ledger.contains(&records[0].id));
        assert!(state.ledger.contains(&reward_id));

        assert!(!state.maturity.created.contains_key(&input));

        assert_eq!(
            state.maturity.created.get(&reward_id),
            Some(&101)
        );

        assert_eq!(
            state.ledger.active.get(&reward_id).unwrap().1,
            miner.descriptor().commitment()
        );
    }

    #[test]
    fn r32b4_invalid_classical_signature() {
        let (mut state, tx, miner, input) =
            fixture(100, 1, UNIT);
        let reward_id = canonical_reward_id_r32(state.ledger.network, state.continuity.tip, 101, &miner.descriptor()).unwrap();

        let before = state.clone();

        assert_eq!(
            state.settle(state.continuity.tip, 101, &[tx],
                Some((reward_id, &miner, blind()))
            ),
            Err(MoneyError::InvalidAuthorization)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn r32b4_invalid_quantum_signature() {
        let (mut state, tx, miner, input) =
            fixture(100, 2, UNIT);
        let reward_id = canonical_reward_id_r32(state.ledger.network, state.continuity.tip, 101, &miner.descriptor()).unwrap();

        let before = state.clone();

        assert_eq!(
            state.settle(state.continuity.tip, 101, &[tx],
                Some((reward_id, &miner, blind()))
            ),
            Err(MoneyError::InvalidAuthorization)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn r32b4_fictitious_fee_rollback() {
        let (mut state, tx, miner, input) =
            fixture(100, 0, 2 * UNIT);
        let reward_id = canonical_reward_id_r32(state.ledger.network, state.continuity.tip, 101, &miner.descriptor()).unwrap();

        let before = state.clone();

        assert_eq!(
            state.settle(state.continuity.tip, 101, &[tx],
                Some((reward_id, &miner, blind()))
            ),
            Err(MoneyError::ConservationFailed)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn r32b4_replay_rejected() {
        let (mut state, tx, miner, input) =
            fixture(100, 0, UNIT);
        let reward_id = canonical_reward_id_r32(state.ledger.network, state.continuity.tip, 101, &miner.descriptor()).unwrap();

        state.settle(state.continuity.tip, 101,
            std::slice::from_ref(&tx),
            Some((reward_id, &miner, blind()))
        ).unwrap();

        let before = state.clone();

        assert_eq!(
            state.settle(state.continuity.tip, 102,
                std::slice::from_ref(&tx),
                Some((canonical_reward_id_r32(state.ledger.network, state.continuity.tip, 102, &miner.descriptor()).unwrap(), &miner, blind()))
            ),
            Err(MoneyError::InvalidAuthorization)
        );

        assert_eq!(state, before);
    }
}



// R32B5B: canonical experimental reward identifiers.
// No public consensus activation.

fn canonical_reward_id_r32(
    network: Id,
    parent: Id,
    height: u64,
    descriptor: &crate::hybrid_output_r16::CommittedOutput,
) -> Result<Id, MoneyError> {
    use sha2::{Digest, Sha256};

    if network == [0; 32]
        || parent == [0; 32]
        || height == 0
    {
        return Err(MoneyError::InvalidContext);
    }

    let mut hasher = Sha256::new();

    hasher.update(
        b"NOVBIT/HYBRID/COINBASE/R32/V1"
    );

    hasher.update(network);
    hasher.update(parent);
    hasher.update(height.to_be_bytes());
    hasher.update(descriptor.digest());

    let id: Id = hasher.finalize().into();

    if id == [0; 32] {
        return Err(MoneyError::InvalidOutput);
    }

    Ok(id)
}

fn verify_reward_id_r32(
    claimed: Id,
    network: Id,
    parent: Id,
    height: u64,
    descriptor: &crate::hybrid_output_r16::CommittedOutput,
) -> Result<(), MoneyError> {

    let expected = canonical_reward_id_r32(
        network, parent, height, descriptor
    )?;

    if claimed != expected {
        return Err(MoneyError::InvalidOutput);
    }

    Ok(())
}

#[cfg(test)]
mod canonical_rewards_r32b5b {
    use super::*;
    use crate::hybrid_output_r16::CommittedOutput;

    const NETWORK: Id = [90; 32];
    const PARENT: Id = [91; 32];

    fn output(owner: u8, amount: u64) -> CommittedOutput {
        let commitment = PedersenGens::default()
            .commit(
                Scalar::from(amount),
                Scalar::from(42u64)
            )
            .compress()
            .to_bytes();

        CommittedOutput::new(
            HybridOwner::from_identity(
                [owner; 32]
            ).unwrap(),
            commitment,
        ).unwrap()
    }

    fn reference() -> Id {
        canonical_reward_id_r32(
            NETWORK, PARENT, 94,
            &output(7, 5_000_000_000)
        ).unwrap()
    }

    #[test]
    fn r32b5b_deterministic_id() {
        assert_eq!(reference(), reference());
        assert_ne!(reference(), [0; 32]);
    }

    #[test]
    fn r32b5b_valid_id_accepted() {
        assert_eq!(
            verify_reward_id_r32(
                reference(), NETWORK, PARENT, 94,
                &output(7, 5_000_000_000)
            ),
            Ok(())
        );
    }

    #[test]
    fn r32b5b_network_substitution() {
        assert_ne!(
            reference(),
            canonical_reward_id_r32(
                [92; 32], PARENT, 94,
                &output(7, 5_000_000_000)
            ).unwrap()
        );
    }

    #[test]
    fn r32b5b_parent_substitution() {
        assert_ne!(
            reference(),
            canonical_reward_id_r32(
                NETWORK, [93; 32], 94,
                &output(7, 5_000_000_000)
            ).unwrap()
        );
    }

    #[test]
    fn r32b5b_height_substitution() {
        assert_ne!(
            reference(),
            canonical_reward_id_r32(
                NETWORK, PARENT, 95,
                &output(7, 5_000_000_000)
            ).unwrap()
        );
    }

    #[test]
    fn r32b5b_owner_substitution() {
        assert_ne!(
            reference(),
            canonical_reward_id_r32(
                NETWORK, PARENT, 94,
                &output(8, 5_000_000_000)
            ).unwrap()
        );
    }

    #[test]
    fn r32b5b_commitment_substitution() {
        assert_ne!(
            reference(),
            canonical_reward_id_r32(
                NETWORK, PARENT, 94,
                &output(7, 5_000_000_001)
            ).unwrap()
        );
    }

    #[test]
    fn r32b5b_forged_id_rejected() {
        let mut forged = reference();
        forged[0] ^= 1;

        assert_eq!(
            verify_reward_id_r32(
                forged, NETWORK, PARENT, 94,
                &output(7, 5_000_000_000)
            ),
            Err(MoneyError::InvalidOutput)
        );
    }

    #[test]
    fn r32b5b_invalid_context_rejected() {
        let value = output(7, 5_000_000_000);

        assert!(
            canonical_reward_id_r32(
                [0; 32], PARENT, 94, &value
            ).is_err()
        );

        assert!(
            canonical_reward_id_r32(
                NETWORK, [0; 32], 94, &value
            ).is_err()
        );

        assert!(
            canonical_reward_id_r32(
                NETWORK, PARENT, 0, &value
            ).is_err()
        );
    }

    #[test]
    fn r32b5b_zero_id_rejected() {
        assert_eq!(
            verify_reward_id_r32(
                [0; 32], NETWORK, PARENT, 94,
                &output(7, 5_000_000_000)
            ),
            Err(MoneyError::InvalidOutput)
        );
    }
}



// R32B5C: mandatory canonical reward verification.
// Experimental settlement only.

#[cfg(test)]
fn test_reward_id_r32b5c(
    height: u64,
    output: &HybridPaymentOutput,
) -> Id {
    canonical_reward_id_r32(
        [90; 32],
        [92; 32],
        height,
        &output.descriptor(),
    ).unwrap()
}

#[cfg(test)]
mod settlement_r32b5c {
    use super::*;
    use crate::hybrid_output_r16::CommittedOutput;

    const NETWORK: Id = [90; 32];
    const CHECKPOINT: Id = [91; 32];
    const PARENT: Id = [92; 32];
    const REWARD: u64 = 5_000_000_000;

    fn payment() -> HybridPaymentOutput {
        let bp = BulletproofGens::new(64, 1);
        let pc = PedersenGens::default();
        let blind = Scalar::from(42u64);

        let mut lt = Transcript::new(b"NOVBIT-LOWER-V1");

        let (lower, commitment) = RangeProof::prove_single(
            &bp, &pc, &mut lt, REWARD, &blind, 64
        ).unwrap();

        let mut ut = Transcript::new(b"NOVBIT-UPPER-V1");

        let (upper, _) = RangeProof::prove_single(
            &bp, &pc, &mut ut,
            MAX_SUPPLY - REWARD, &(-blind), 64
        ).unwrap();

        HybridPaymentOutput::new(
            CommittedOutput::new(
                HybridOwner::from_identity([7; 32]).unwrap(),
                commitment.to_bytes(),
            ).unwrap(),
            lower.to_bytes(),
            upper.to_bytes(),
        ).unwrap()
    }

    fn fresh() -> HybridSettlementR32 {
        HybridSettlementR32::new(
            NETWORK, CHECKPOINT, PARENT
        ).unwrap()
    }

    fn reject(parent: Id, id: Id, output: &HybridPaymentOutput) {
        let mut state = fresh();
        let before = state.clone();

        assert!(state.settle(
            parent, 1, &[],
            Some((id, output, Scalar::from(42u64)))
        ).is_err());

        assert_eq!(state, before);
    }

    #[test]
    fn r32b5c_canonical_reward_accepted() {
        let mut state = fresh();
        let output = payment();
        let id = test_reward_id_r32b5c(1, &output);

        state.settle(
            PARENT, 1, &[],
            Some((id, &output, Scalar::from(42u64)))
        ).unwrap();

        assert!(state.ledger.contains(&id));
        assert_eq!(state.issued, REWARD);
    }

    #[test]
    fn r32b5d2_stale_parent_with_canonical_reward() {
        let mut state = fresh();
        let output = payment();
        let id = test_reward_id_r32b5c(1, &output);
        state.settle(PARENT, 1, &[], Some((id, &output, Scalar::from(42u64)))).unwrap();
        let before = state.clone();
        let stale = test_reward_id_r32b5c(2, &output);
        assert_eq!(state.settle(PARENT, 2, &[], Some((stale, &output, Scalar::from(42u64)))), Err(MoneyError::InvalidContext));
        assert_eq!(state, before);
        let tip = state.continuity.tip;
        let valid = canonical_reward_id_r32(NETWORK, tip, 2, &output.descriptor()).unwrap();
        state.settle(tip, 2, &[], Some((valid, &output, Scalar::from(42u64)))).unwrap();
        assert_ne!(state.continuity.tip, tip);
    }

    #[test]
    fn r32b5c_arbitrary_id_rejected() {
        reject(PARENT, [7; 32], &payment());
    }

    #[test]
    fn r32b5c_modified_id_rejected() {
        let output = payment();
        let mut id = test_reward_id_r32b5c(1, &output);
        id[0] ^= 1;
        reject(PARENT, id, &output);
    }

    #[test]
    fn r32b5c_wrong_parent_rejected() {
        let output = payment();
        let id = test_reward_id_r32b5c(1, &output);
        reject([93; 32], id, &output);
    }

    #[test]
    fn r32b5c_wrong_network_rejected() {
        let output = payment();

        let id = canonical_reward_id_r32(
            [94; 32], PARENT, 1, &output.descriptor()
        ).unwrap();

        reject(PARENT, id, &output);
    }

    #[test]
    fn r32b5c_wrong_height_rejected() {
        let output = payment();
        let id = test_reward_id_r32b5c(2, &output);
        reject(PARENT, id, &output);
    }

    #[test]
    fn r32b5c_zero_parent_rejected() {
        let output = payment();
        let id = test_reward_id_r32b5c(1, &output);
        reject([0; 32], id, &output);
    }

    #[test]
    fn r32b5c_zero_id_rejected() {
        reject(PARENT, [0; 32], &payment());
    }
}


// R32B5D1: experimental settlement continuity.
// This commitment is not a proof-of-work block hash.

#[derive(Clone, Debug, PartialEq, Eq)]
struct HybridContinuityR32D1 {
    network: Id,
    authorization_checkpoint: Id,
    tip: Id,
    height: u64,
}

impl HybridContinuityR32D1 {
    fn new(
        network: Id,
        checkpoint: Id,
        initial_parent: Id,
    ) -> Result<Self, MoneyError> {
        if network == [0; 32]
            || checkpoint == [0; 32]
            || initial_parent == [0; 32]
        {
            return Err(MoneyError::InvalidContext);
        }

        Ok(Self {
            network,
            authorization_checkpoint: checkpoint,
            tip: initial_parent,
            height: 0,
        })
    }

    fn verify_parent(
        &self,
        parent: Id,
        height: u64,
    ) -> Result<(), MoneyError> {
        if parent == [0; 32] || parent != self.tip {
            return Err(MoneyError::InvalidContext);
        }

        if self.height.checked_add(1) != Some(height) {
            return Err(MoneyError::InvalidContext);
        }

        Ok(())
    }

    fn advance(
        &mut self,
        parent: Id,
        height: u64,
        transition: Id,
    ) -> Result<(), MoneyError> {
        self.verify_parent(parent, height)?;

        if transition == [0; 32] || transition == parent {
            return Err(MoneyError::InvalidContext);
        }

        self.tip = transition;
        self.height = height;

        Ok(())
    }
}

#[cfg(test)]
mod continuity_r32b5d1 {
    use super::*;

    fn fresh() -> HybridContinuityR32D1 {
        HybridContinuityR32D1::new(
            [90; 32], [91; 32], [92; 32]
        ).unwrap()
    }

    #[test]
    fn r32b5d1_initial_state() {
        let state = fresh();
        assert_eq!(state.height, 0);
        assert_eq!(state.tip, [92; 32]);
        assert_eq!(state.authorization_checkpoint, [91; 32]);
    }

    #[test]
    fn r32b5d1_valid_parent() {
        let mut state = fresh();
        state.advance([92; 32], 1, [93; 32]).unwrap();
        assert_eq!(state.height, 1);
        assert_eq!(state.tip, [93; 32]);
    }

    #[test]
    fn r32b5d1_wrong_parent() {
        let mut state = fresh();
        let before = state.clone();

        assert_eq!(
            state.advance([99; 32], 1, [93; 32]),
            Err(MoneyError::InvalidContext)
        );

        assert_eq!(state, before);
    }

    #[test]
    fn r32b5d1_zero_parent() {
        let mut state = fresh();
        let before = state.clone();

        assert!(state.advance(
            [0; 32], 1, [93; 32]
        ).is_err());

        assert_eq!(state, before);
    }

    #[test]
    fn r32b5d1_old_parent_rejected() {
        let mut state = fresh();

        state.advance([92; 32], 1, [93; 32]).unwrap();

        let before = state.clone();

        assert!(state.advance(
            [92; 32], 2, [94; 32]
        ).is_err());

        assert_eq!(state, before);
    }

    #[test]
    fn r32b5d1_height_gap_rejected() {
        let mut state = fresh();
        let before = state.clone();

        assert!(state.advance(
            [92; 32], 2, [93; 32]
        ).is_err());

        assert_eq!(state, before);
    }

    #[test]
    fn r32b5d1_zero_transition_rejected() {
        let mut state = fresh();
        let before = state.clone();

        assert!(state.advance(
            [92; 32], 1, [0; 32]
        ).is_err());

        assert_eq!(state, before);
    }

    #[test]
    fn r32b5d1_self_parent_rejected() {
        let mut state = fresh();
        let before = state.clone();

        assert!(state.advance(
            [92; 32], 1, [92; 32]
        ).is_err());

        assert_eq!(state, before);
    }

    #[test]
    fn r32b5d1_consecutive_transitions() {
        let mut state = fresh();

        state.advance([92; 32], 1, [93; 32]).unwrap();
        state.advance([93; 32], 2, [94; 32]).unwrap();
        state.advance([94; 32], 3, [95; 32]).unwrap();

        assert_eq!(state.height, 3);
        assert_eq!(state.tip, [95; 32]);
        assert_eq!(state.network, [90; 32]);
        assert_eq!(state.authorization_checkpoint, [91; 32]);
    }

    #[test]
    fn r32b5d1_invalid_initial_context() {
        assert!(HybridContinuityR32D1::new(
            [0; 32], [91; 32], [92; 32]
        ).is_err());

        assert!(HybridContinuityR32D1::new(
            [90; 32], [0; 32], [92; 32]
        ).is_err());

        assert!(HybridContinuityR32D1::new(
            [90; 32], [91; 32], [0; 32]
        ).is_err());
    }
}


// R32B5D2: semantic transition commitment, not a PoW block hash.
fn transition_id_r32d2(network: Id, checkpoint: Id, parent: Id, height: u64,
    ids: &[Id], reward: Option<Id>) -> Id {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"NOVBIT/HYBRID/SETTLEMENT/R32D2/V1");
    h.update(network); h.update(checkpoint); h.update(parent);
    h.update(height.to_be_bytes()); h.update((ids.len() as u64).to_be_bytes());
    for id in ids { h.update(id); }
    match reward { Some(id) => { h.update([1u8]); h.update(id); }, None => h.update([0u8]) }
    h.finalize().into()
}

#[cfg(test)]
mod integration_r32b5d2 {
    use super::*;
    fn fresh() -> HybridSettlementR32 {
        HybridSettlementR32::new([90;32], [91;32], [92;32]).unwrap()
    }
    fn digest(ids: &[Id], reward: Option<Id>) -> Id {
        transition_id_r32d2([90;32], [91;32], [92;32], 1, ids, reward)
    }
    #[test] fn r32b5d2_order_bound() {
        assert_ne!(digest(&[[1;32],[2;32]],None), digest(&[[2;32],[1;32]],None));
    }
    #[test] fn r32b5d2_reward_bound() {
        assert_ne!(digest(&[],None),digest(&[],Some([1;32])));
    }
    #[test] fn r32b5d2_deterministic() {
        assert_eq!(digest(&[[1;32]],None),digest(&[[1;32]],None));
    }
    #[test] fn r32b5d2_wrong_parent_rollback() {
        let mut s = fresh(); let before = s.clone();
        assert_eq!(s.settle([93;32],1,&[],None),Err(MoneyError::InvalidContext));
        assert_eq!(s,before);
    }
    #[test] fn r32b5d2_missing_reward_rollback() {
        let mut s = fresh(); let before = s.clone();
        assert_eq!(s.settle([92;32],1,&[],None),Err(MoneyError::InvalidOutput));
        assert_eq!(s,before);
    }
}


// R32B5E: experimental PoW gate, not the public block format.
fn hybrid_work_hash_r32e(transition: Id, bits: u32, nonce: u64) -> Id {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"NOVBIT/HYBRID/WORK/R32E/V1");
    h.update(transition);
    h.update(bits.to_be_bytes());
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

impl HybridSettlementR32 {
    // Difficulty is supplied by the trusted experimental caller.
    fn settle_with_work_r32e(&mut self, parent: Id, height: u64,
        transactions: &[HybridSignedTransaction],
        reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
        expected_bits: u32, nonce: u64) -> Result<(), MoneyError> {
        self.continuity.verify_parent(parent, height)?;
        if transactions.len() > crate::block::MAX_TRANSACTIONS {
            return Err(MoneyError::InvalidContext);
        }
        let ids = transactions.iter().map(|tx| tx.intent().intent_id()
            .map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
        let transition = transition_id_r32d2(self.ledger.network, self.ledger.checkpoint,
            parent, height, &ids, reward.as_ref().map(|r| r.0));
        if !crate::difficulty::valid_legacy_work(&hybrid_work_hash_r32e(transition, expected_bits, nonce), expected_bits) {
            return Err(MoneyError::InvalidContext);
        }
        self.settle(parent, height, transactions, reward)
    }
}

#[cfg(test)]
mod work_r32b5e {
    use super::*;
    fn fresh() -> HybridSettlementR32 {
        HybridSettlementR32::new([90;32], [91;32], [92;32]).unwrap()
    }
    fn transition(reward: Option<Id>) -> Id {
        transition_id_r32d2([90;32], [91;32], [92;32], 1, &[], reward)
    }
    fn nonce(t: Id, valid: bool) -> u64 {
        (0..10000).find(|n| crate::difficulty::valid_legacy_work(&hybrid_work_hash_r32e(t, 4, *n), 4)==valid).unwrap()
    }
    #[test] fn r32b5e_bad_work_rollback() {
        let mut s=fresh(); let before=s.clone();
        assert_eq!(s.settle_with_work_r32e([92;32],1,&[],None,4,nonce(transition(None),false)),Err(MoneyError::InvalidContext));
        assert_eq!(s,before);
    }
    #[test] fn r32b5e_work_does_not_bypass_reward() {
        let mut s=fresh(); let before=s.clone();
        assert_eq!(s.settle_with_work_r32e([92;32],1,&[],None,4,nonce(transition(None),true)),Err(MoneyError::InvalidOutput));
        assert_eq!(s,before);
    }
    #[test] fn r32b5e_zero_difficulty_rejected() {
        let mut s=fresh(); let before=s.clone();
        assert_eq!(s.settle_with_work_r32e([92;32],1,&[],None,0,0),Err(MoneyError::InvalidContext));
        assert_eq!(s,before);
    }
    #[test] fn r32b5e_hash_binds_transition_and_difficulty() {
        let t=transition(None);
        assert_ne!(hybrid_work_hash_r32e(t,4,0),hybrid_work_hash_r32e(transition(Some([1;32])),4,0));
        assert_ne!(hybrid_work_hash_r32e(t,4,0),hybrid_work_hash_r32e(t,5,0));
        assert_ne!(hybrid_work_hash_r32e(t,4,0),hybrid_work_hash_r32e(t,4,1));
    }
    #[test] fn r32b5e_valid_reward_with_work() {
        let mut s=fresh();
        let bp=BulletproofGens::new(64,1); let pc=PedersenGens::default();
        let blind=Scalar::from(42u64); let amount=5_000_000_000u64;
        let (lo,c)=RangeProof::prove_single(&bp,&pc,&mut Transcript::new(b"NOVBIT-LOWER-V1"),amount,&blind,64).unwrap();
        let (hi,_)=RangeProof::prove_single(&bp,&pc,&mut Transcript::new(b"NOVBIT-UPPER-V1"),MAX_SUPPLY-amount,&(-blind),64).unwrap();
        let d=crate::hybrid_output_r16::CommittedOutput::new(HybridOwner::from_identity([7;32]).unwrap(),c.to_bytes()).unwrap();
        let out=HybridPaymentOutput::new(d,lo.to_bytes(),hi.to_bytes()).unwrap();
        let id=canonical_reward_id_r32([90;32],[92;32],1,&out.descriptor()).unwrap();
        let t=transition(Some(id));
        assert_eq!(s.settle_with_work_r32e([92;32],1,&[],Some((id,&out,blind)),4,nonce(t,true)),Ok(()));
        assert_eq!(s.continuity.tip,t); assert_eq!(s.issued,amount);
    }
}


// R32B5F: encapsulated experimental validation; not public consensus.
mod guarded_r32f {
    use super::*;
    use crate::difficulty::{DifficultyState, INITIAL_BITS};
    use sha2::{Digest, Sha256};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct GuardedSettlement {
        money: HybridSettlementR32,
        difficulty: DifficultyState,
        work_tip: Id,
        cumulative_work: u128,
    }

    fn work_hash(previous: Id, transition: Id, timestamp: u64, bits: u32, nonce: u64) -> Id {
        let mut h = Sha256::new();
        h.update(b"NOVBIT/HYBRID/WORK/R32F/V1");
        h.update(previous); h.update(transition); h.update(timestamp.to_be_bytes());
        h.update(bits.to_be_bytes()); h.update(nonce.to_be_bytes());
        h.finalize().into()
    }

    impl GuardedSettlement {
        pub(super) fn new(network: Id, checkpoint: Id, parent: Id, timestamp: u64) -> Result<Self, MoneyError> {
            Ok(Self { money: HybridSettlementR32::new(network, checkpoint, parent)?,
                difficulty: DifficultyState::new_legacy(0, timestamp, INITIAL_BITS).map_err(|_| MoneyError::InvalidContext)?,
                work_tip: parent, cumulative_work: 0 })
        }
        pub(super) fn next_bits(&self) -> u32 { self.difficulty.next_bits() }

        pub(super) fn cumulative_work(&self) -> u128 {
            self.cumulative_work
        }
        pub(super) fn apply(&mut self, parent: Id, height: u64, timestamp: u64, now: u64,
            txs: &[HybridSignedTransaction], reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
            nonce: u64) -> Result<(), MoneyError> {
            self.money.continuity.verify_parent(parent, height)?;
            if now == 0 || txs.len() > crate::block::MAX_TRANSACTIONS { return Err(MoneyError::InvalidContext); }
            let bits = self.next_bits();
            let mut candidate = self.clone();
            candidate.difficulty.accept(height, timestamp, bits, now).map_err(|_| MoneyError::InvalidContext)?;
            let ids = txs.iter().map(|tx| tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
            let transition = transition_id_r32d2(self.money.ledger.network, self.money.ledger.checkpoint,
                parent, height, &ids, reward.as_ref().map(|r| r.0));
            let hash = work_hash(self.work_tip, transition, timestamp, bits, nonce);
            if !crate::difficulty::valid_legacy_work(&hash, bits) { return Err(MoneyError::InvalidContext); }
            candidate.money.settle(parent, height, txs, reward)?;
            let block_work = crate::difficulty::expected_work(bits)
                .map_err(|_| MoneyError::InvalidContext)?;

            candidate.cumulative_work = candidate.cumulative_work
                .checked_add(block_work)
                .ok_or(MoneyError::InvalidContext)?;

            candidate.work_tip = hash;
            *self = candidate;
            Ok(())
        }
    }


    // R32B5I: experimental branch replay and selection.
    // No externally supplied cumulative work or ledger state.

    const MAX_BRANCH_R32I: usize = 2048;

    pub(super) struct BranchBlockR32I<'a> {
        parent: Id,
        height: u64,
        timestamp: u64,
        transactions: &'a [HybridSignedTransaction],
        reward: Option<(Id, &'a HybridPaymentOutput, Scalar)>,
        nonce: u64,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct BranchSelectorR32I {
        anchor: GuardedSettlement,
        active: GuardedSettlement,
    }

    impl BranchSelectorR32I {
        pub(super) fn new(
            network: Id,
            checkpoint: Id,
            parent: Id,
            timestamp: u64,
        ) -> Result<Self, MoneyError> {
            let anchor = GuardedSettlement::new(
                network, checkpoint, parent, timestamp
            )?;

            Ok(Self {
                active: anchor.clone(),
                anchor,
            })
        }

        pub(super) fn validate(
            &self,
            blocks: &[BranchBlockR32I<'_>],
            now: u64,
        ) -> Result<GuardedSettlement, MoneyError> {
            if now == 0 || blocks.len() > MAX_BRANCH_R32I {
                return Err(MoneyError::InvalidContext);
            }

            let mut candidate = self.anchor.clone();

            for block in blocks {
                candidate.apply(
                    block.parent,
                    block.height,
                    block.timestamp,
                    now,
                    block.transactions,
                    block.reward,
                    block.nonce,
                )?;
            }

            Ok(candidate)
        }

        pub(super) fn consider(
            &mut self,
            blocks: &[BranchBlockR32I<'_>],
            now: u64,
        ) -> Result<bool, MoneyError> {
            let candidate = self.validate(blocks, now)?;

            if candidate.cumulative_work()
                <= self.active.cumulative_work()
            {
                return Ok(false);
            }

            self.active = candidate;
            Ok(true)
        }
    }



    // R32B5LC3: experimental canonical block codec.
    // Decoding is not consensus validation.

    const MAGIC_R32LC: &[u8] =
        b"NOVBIT/HYBRID/BLOCK/R32LC/V1";

    const MAX_BLOCK_BYTES_R32LC: usize =
        8 * 1024 * 1024;

    const MAX_TX_BYTES_R32LC: usize =
        1024 * 1024;

    struct OwnedBlockR32LC {
        parent: Id,
        height: u64,
        timestamp: u64,
        transactions: Vec<HybridSignedTransaction>,
        reward: Option<(Id, HybridPaymentOutput, Scalar)>,
        nonce: u64,
    }

    fn take_r32lc<'a>(
        bytes: &'a [u8],
        cursor: &mut usize,
        count: usize,
    ) -> Result<&'a [u8], MoneyError> {
        let end = cursor.checked_add(count)
            .ok_or(MoneyError::InvalidContext)?;

        let value = bytes.get(*cursor..end)
            .ok_or(MoneyError::InvalidContext)?;

        *cursor = end;
        Ok(value)
    }

    fn array_r32lc<const N: usize>(
        bytes: &[u8],
        cursor: &mut usize,
    ) -> Result<[u8; N], MoneyError> {
        take_r32lc(bytes, cursor, N)?
            .try_into()
            .map_err(|_| MoneyError::InvalidContext)
    }

    fn append_r32lc(
        bytes: &mut Vec<u8>,
        data: &[u8],
    ) -> Result<(), MoneyError> {
        let size = bytes.len().checked_add(data.len())
            .ok_or(MoneyError::InvalidContext)?;

        if size > MAX_BLOCK_BYTES_R32LC {
            return Err(MoneyError::InvalidContext);
        }

        bytes.extend_from_slice(data);
        Ok(())
    }

    fn encode_block_r32lc(
        block: &BranchBlockR32I<'_>,
    ) -> Result<Vec<u8>, MoneyError> {
        if block.parent == [0;32]
            || block.height == 0
            || block.timestamp == 0
            || block.transactions.len() > 64
        {
            return Err(MoneyError::InvalidContext);
        }

        let mut bytes = MAGIC_R32LC.to_vec();

        append_r32lc(&mut bytes, &block.parent)?;
        append_r32lc(&mut bytes, &block.height.to_be_bytes())?;
        append_r32lc(&mut bytes, &block.timestamp.to_be_bytes())?;
        append_r32lc(&mut bytes, &block.nonce.to_be_bytes())?;

        let count = u32::try_from(block.transactions.len())
            .map_err(|_| MoneyError::InvalidContext)?;

        append_r32lc(&mut bytes, &count.to_be_bytes())?;

        for tx in block.transactions {
            let encoded = tx.canonical_bytes()
                .map_err(|_| MoneyError::InvalidAuthorization)?;

            if encoded.is_empty()
                || encoded.len() > MAX_TX_BYTES_R32LC
            {
                return Err(MoneyError::InvalidContext);
            }

            let length = u32::try_from(encoded.len())
                .map_err(|_| MoneyError::InvalidContext)?;

            append_r32lc(&mut bytes, &length.to_be_bytes())?;
            append_r32lc(&mut bytes, &encoded)?;
        }

        match &block.reward {
            None => {
                append_r32lc(&mut bytes, &[0])?;
            }
            Some((id, output, blind)) => {
                if *id == [0;32] {
                    return Err(MoneyError::InvalidOutput);
                }

                append_r32lc(&mut bytes, &[1])?;
                append_r32lc(&mut bytes, id)?;

                let descriptor = output.descriptor().encode();

                append_r32lc(&mut bytes, &descriptor)?;
                append_r32lc(&mut bytes, output.lower_proof())?;
                append_r32lc(&mut bytes, output.upper_proof())?;
                append_r32lc(&mut bytes, &blind.to_bytes())?;
            }
        }

        Ok(bytes)
    }

    impl OwnedBlockR32LC {
        fn borrowed(&self) -> BranchBlockR32I<'_> {
            BranchBlockR32I {
                parent: self.parent,
                height: self.height,
                timestamp: self.timestamp,
                transactions: &self.transactions,
                reward: self.reward.as_ref().map(
                    |(id, output, blind)| (*id, output, *blind)
                ),
                nonce: self.nonce,
            }
        }

        fn decode(bytes: &[u8]) -> Result<Self, MoneyError> {
            if bytes.len() > MAX_BLOCK_BYTES_R32LC {
                return Err(MoneyError::InvalidContext);
            }

            let mut cursor = 0usize;

            if take_r32lc(
                bytes, &mut cursor, MAGIC_R32LC.len()
            )? != MAGIC_R32LC {
                return Err(MoneyError::InvalidContext);
            }

            let parent = array_r32lc::<32>(bytes, &mut cursor)?;

            let height = u64::from_be_bytes(
                array_r32lc::<8>(bytes, &mut cursor)?
            );

            let timestamp = u64::from_be_bytes(
                array_r32lc::<8>(bytes, &mut cursor)?
            );

            let nonce = u64::from_be_bytes(
                array_r32lc::<8>(bytes, &mut cursor)?
            );

            let count = u32::from_be_bytes(
                array_r32lc::<4>(bytes, &mut cursor)?
            ) as usize;

            if parent == [0;32]
                || height == 0
                || timestamp == 0
                || count > 64
            {
                return Err(MoneyError::InvalidContext);
            }

            let mut transactions = Vec::with_capacity(count);

            for _ in 0..count {
                let length = u32::from_be_bytes(
                    array_r32lc::<4>(bytes, &mut cursor)?
                ) as usize;

                if length == 0 || length > MAX_TX_BYTES_R32LC {
                    return Err(MoneyError::InvalidContext);
                }

                let tx = HybridSignedTransaction::
                    decode_canonical_r32lb(
                        take_r32lc(bytes, &mut cursor, length)?
                    ).map_err(
                        |_| MoneyError::InvalidAuthorization
                    )?;

                transactions.push(tx);
            }

            let flag = array_r32lc::<1>(bytes, &mut cursor)?[0];

            let reward = match flag {
                0 => None,
                1 => {
                    let id = array_r32lc::<32>(
                        bytes, &mut cursor
                    )?;

                    if id == [0;32] {
                        return Err(MoneyError::InvalidOutput);
                    }

                    let descriptor =
                        crate::hybrid_output_r16::CommittedOutput::decode(
                            take_r32lc(
                                bytes, &mut cursor,
                                crate::hybrid_output_r16::OUTPUT_ENCODED_SIZE
                            )?
                        ).map_err(|_| MoneyError::InvalidOutput)?;

                    let lower = take_r32lc(
                        bytes, &mut cursor, 672
                    )?.to_vec();

                    let upper = take_r32lc(
                        bytes, &mut cursor, 672
                    )?.to_vec();

                    let blind = Option::<Scalar>::from(
                        Scalar::from_canonical_bytes(
                            array_r32lc::<32>(bytes, &mut cursor)?
                        )
                    ).ok_or(MoneyError::InvalidContext)?;

                    let output = HybridPaymentOutput::new(
                        descriptor, lower, upper
                    ).map_err(|_| MoneyError::InvalidOutput)?;

                    Some((id, output, blind))
                }
                _ => return Err(MoneyError::InvalidContext),
            };

            if cursor != bytes.len() {
                return Err(MoneyError::InvalidContext);
            }

            let value = Self {
                parent, height, timestamp,
                transactions, reward, nonce,
            };

            if encode_block_r32lc(&value.borrowed())?
                .as_slice() != bytes
            {
                return Err(MoneyError::InvalidContext);
            }

            Ok(value)
        }
    }



    // R32B5LD2: immutable experimental block storage.
    // Integrity is not a substitute for consensus validation.
    // Publication uses a same-directory hard link without overwrite.

    const MAGIC_R32LD: &[u8] =
        b"NOVBIT/HYBRID/STORE/R32LD/V1";

    const MAX_FILE_R32LD: usize =
        MAX_BLOCK_BYTES_R32LC + 128;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum StoreErrorR32LD {
        Io,
        Format,
        Limit,
        Integrity,
        Consensus,
        Exists,
    }

    fn digest_r32ld(bytes: &[u8]) -> [u8;32] {
        let mut hash = sha2::Sha256::new();
        hash.update(b"NOVBIT/HYBRID/STORAGE/CHECKSUM/V1");
        hash.update(bytes);
        hash.finalize().into()
    }

    fn pack_r32ld(
        block: &BranchBlockR32I<'_>,
    ) -> Result<Vec<u8>, StoreErrorR32LD> {
        let encoded = encode_block_r32lc(block)
            .map_err(|_| StoreErrorR32LD::Format)?;

        if encoded.is_empty()
            || encoded.len() > MAX_BLOCK_BYTES_R32LC
        {
            return Err(StoreErrorR32LD::Limit);
        }

        let mut bytes = MAGIC_R32LD.to_vec();

        bytes.extend_from_slice(
            &(encoded.len() as u64).to_be_bytes()
        );

        bytes.extend_from_slice(&encoded);

        let checksum = digest_r32ld(&bytes);
        bytes.extend_from_slice(&checksum);

        if bytes.len() > MAX_FILE_R32LD {
            return Err(StoreErrorR32LD::Limit);
        }

        Ok(bytes)
    }

    fn unpack_r32ld(
        bytes: &[u8],
    ) -> Result<OwnedBlockR32LC, StoreErrorR32LD> {
        if bytes.len() > MAX_FILE_R32LD {
            return Err(StoreErrorR32LD::Limit);
        }

        let header = MAGIC_R32LD.len() + 8;

        if bytes.len() < header + 32 {
            return Err(StoreErrorR32LD::Format);
        }

        if !bytes.starts_with(MAGIC_R32LD) {
            return Err(StoreErrorR32LD::Format);
        }

        let length = u64::from_be_bytes(
            bytes[MAGIC_R32LD.len()..header]
                .try_into()
                .map_err(|_| StoreErrorR32LD::Format)?
        );

        if length == 0
            || length > MAX_BLOCK_BYTES_R32LC as u64
        {
            return Err(StoreErrorR32LD::Limit);
        }

        let end = header.checked_add(length as usize)
            .ok_or(StoreErrorR32LD::Limit)?;

        if end.checked_add(32) != Some(bytes.len()) {
            return Err(StoreErrorR32LD::Format);
        }

        let checksum = digest_r32ld(&bytes[..end]);

        if checksum.as_slice() != &bytes[end..] {
            return Err(StoreErrorR32LD::Integrity);
        }

        OwnedBlockR32LC::decode(&bytes[header..end])
            .map_err(|_| StoreErrorR32LD::Format)
    }

    fn validate_stored_block_r32ld(
        parent: &GuardedSettlement,
        block: &OwnedBlockR32LC,
        now: u64,
    ) -> Result<GuardedSettlement, StoreErrorR32LD> {
        let mut candidate = parent.clone();
        let b = block.borrowed();

        candidate.apply(
            b.parent,
            b.height,
            b.timestamp,
            now,
            b.transactions,
            b.reward,
            b.nonce,
        ).map_err(|_| StoreErrorR32LD::Consensus)?;

        Ok(candidate)
    }

    fn load_block_r32ld(
        path: &std::path::Path,
        parent: &GuardedSettlement,
        now: u64,
    ) -> Result<(OwnedBlockR32LC, GuardedSettlement), StoreErrorR32LD> {
        use std::io::Read;

        let metadata = std::fs::symlink_metadata(path)
            .map_err(|_| StoreErrorR32LD::Io)?;

        if !metadata.file_type().is_file() {
            return Err(StoreErrorR32LD::Format);
        }

        if metadata.len() > MAX_FILE_R32LD as u64 {
            return Err(StoreErrorR32LD::Limit);
        }

        let file = std::fs::File::open(path)
            .map_err(|_| StoreErrorR32LD::Io)?;

        let mut bytes = Vec::new();

        file.take(MAX_FILE_R32LD as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StoreErrorR32LD::Io)?;

        let block = unpack_r32ld(&bytes)?;

        let candidate = validate_stored_block_r32ld(
            parent, &block, now
        )?;

        Ok((block, candidate))
    }

    fn save_new_block_r32ld(
        path: &std::path::Path,
        parent: &GuardedSettlement,
        block: &BranchBlockR32I<'_>,
        now: u64,
    ) -> Result<GuardedSettlement, StoreErrorR32LD> {
        use std::io::Write;

        let bytes = pack_r32ld(block)?;

        let decoded = unpack_r32ld(&bytes)?;

        let candidate = validate_stored_block_r32ld(
            parent, &decoded, now
        )?;

        let directory = path.parent()
            .ok_or(StoreErrorR32LD::Format)?;

        let name = path.file_name()
            .ok_or(StoreErrorR32LD::Format)?;

        let mut temporary_name = name.to_os_string();
        temporary_name.push(".pending-r32ld");

        let temporary = directory.join(temporary_name);

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    StoreErrorR32LD::Exists
                } else {
                    StoreErrorR32LD::Io
                }
            })?;

        let written = file.write_all(&bytes)
            .and_then(|_| file.sync_all());

        drop(file);

        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
            return Err(StoreErrorR32LD::Io);
        }

        let published = std::fs::hard_link(
            &temporary, path
        );

        let _ = std::fs::remove_file(&temporary);

        published.map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                StoreErrorR32LD::Exists
            } else {
                StoreErrorR32LD::Io
            }
        })?;

        Ok(candidate)
    }


    // R32B5LE-B: experimental disk-backed branch selection.
    // The active state remains in memory.
    impl BranchSelectorR32I {
        fn validate_disk_r32le(
            &self,
            paths: &[std::path::PathBuf],
            now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            if now == 0 || paths.len() > MAX_BRANCH_R32I {
                return Err(StoreErrorR32LD::Limit);
            }

            let mut candidate = self.anchor.clone();

            for path in paths {
                let (_, next) = load_block_r32ld(
                    path, &candidate, now
                )?;
                candidate = next;
            }

            Ok(candidate)
        }

        fn consider_disk_r32le(
            &mut self,
            paths: &[std::path::PathBuf],
            now: u64,
        ) -> Result<bool, StoreErrorR32LD> {
            let candidate = self.validate_disk_r32le(
                paths, now
            )?;

            if candidate.cumulative_work()
                <= self.active.cumulative_work()
            {
                return Ok(false);
            }

            self.active = candidate;
            Ok(true)
        }
    }

    // R32B5LE-C: immutable active-branch publication.
    // Experimental single-writer operation.
    // Recovery and trusted rollback protection are separate.
    impl BranchSelectorR32I {
        fn publish_disk_r32lec(
            &mut self,
            paths: &[std::path::PathBuf],
            publication: &std::path::Path,
            now: u64,
        ) -> Result<bool, MoneyError> {
            use std::io::Write;
            use sha2::{Digest, Sha256};

            let candidate = self.validate_disk_r32le(
                paths, now
            ).map_err(|_| MoneyError::InvalidContext)?;

            if candidate.cumulative_work()
                <= self.active.cumulative_work()
            {
                return Ok(false);
            }

            let mut bytes = Vec::new();

            bytes.extend_from_slice(
                b"NOVBIT/HYBRID/ACTIVE/R32LEC/V1"
            );

            bytes.extend_from_slice(
                &candidate.money.ledger.network
            );

            bytes.extend_from_slice(
                &candidate.money.ledger.checkpoint
            );

            bytes.extend_from_slice(
                &self.anchor.money.continuity.tip
            );

            bytes.extend_from_slice(
                &candidate.money.height.to_be_bytes()
            );

            bytes.extend_from_slice(
                &candidate.cumulative_work().to_be_bytes()
            );

            bytes.extend_from_slice(
                &candidate.money.continuity.tip
            );

            bytes.extend_from_slice(
                &candidate.work_tip
            );

            bytes.extend_from_slice(
                &(paths.len() as u32).to_be_bytes()
            );

            for path in paths {
                let name = path.to_str()
                    .ok_or(MoneyError::InvalidContext)?;

                let name = name.as_bytes();

                if name.is_empty() || name.len() > 4096 {
                    return Err(MoneyError::InvalidContext);
                }

                bytes.extend_from_slice(
                    &(name.len() as u32).to_be_bytes()
                );

                bytes.extend_from_slice(name);
            }

            let digest = Sha256::digest(&bytes);
            bytes.extend_from_slice(&digest);

            let parent = publication.parent()
                .ok_or(MoneyError::InvalidContext)?;

            let filename = publication.file_name()
                .and_then(|name| name.to_str())
                .ok_or(MoneyError::InvalidContext)?;

            let temporary = parent.join(
                format!("{}.pending", filename)
            );

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .map_err(|_| MoneyError::InvalidContext)?;

            let result = (|| -> std::io::Result<()> {
                #[cfg(test)]
                if let Some(marker) =
                    std::env::var_os("NOVBIT_G2B1_CRASH_MARKER")
                {
                    let marker = std::path::PathBuf::from(marker);

                    if marker.parent() == Some(parent) {
                        let split = bytes.len() / 2;

                        file.write_all(&bytes[..split])?;
                        file.sync_all()?;

                        std::fs::write(
                            &marker,
                            std::process::id().to_string()
                        )?;

                        loop {
                            std::thread::sleep(
                                std::time::Duration::from_millis(100)
                            );
                        }
                    }
                }

                file.write_all(&bytes)?;
                file.sync_all()?;
                Ok(())
            })();

            drop(file);

            if result.is_err() {
                let _ = std::fs::remove_file(&temporary);
                return Err(MoneyError::InvalidContext);
            }

            #[cfg(test)]
            {
                if let (Ok(stage), Some(marker)) = (
                    std::env::var("NOVBIT_G2B2_STAGE"),
                    std::env::var_os("NOVBIT_G2B2_MARKER"),
                ) {
                    let marker = std::path::PathBuf::from(marker);
                    if stage == "before"
                        && marker.parent() == Some(parent)
                    {
                        std::fs::write(
                            &marker,
                            std::process::id().to_string()
                        ).expect("G2B2 marker");

                        loop {
                            std::thread::sleep(
                                std::time::Duration::from_millis(100)
                            );
                        }
                    }
                }
            }

            // Hard-link publication refuses an existing target.
            // No replacement of an earlier publication.
            if std::fs::hard_link(
                &temporary, publication
            ).is_err() {
                let _ = std::fs::remove_file(&temporary);
                return Err(MoneyError::InvalidContext);
            }

            #[cfg(test)]
            {
                if let (Ok(stage), Some(marker)) = (
                    std::env::var("NOVBIT_G2B2_STAGE"),
                    std::env::var_os("NOVBIT_G2B2_MARKER"),
                ) {
                    let marker = std::path::PathBuf::from(marker);
                    if stage == "after"
                        && marker.parent() == Some(parent)
                    {
                        std::fs::write(
                            &marker,
                            std::process::id().to_string()
                        ).expect("G2B2 marker");

                        loop {
                            std::thread::sleep(
                                std::time::Duration::from_millis(100)
                            );
                        }
                    }
                }
            }

            // Publication succeeded. Temporary cleanup is
            // best-effort and must not undo the committed state.
            let _ = std::fs::remove_file(&temporary);

            self.active = candidate;

            Ok(true)
        }
    }

    // R32B5LE-D: bounded recovery of an immutable publication.
    // The publication path must be selected by the trusted caller.
    // A checksum alone is not trusted rollback protection.

    const MAGIC_R32LED: &[u8] =
        b"NOVBIT/HYBRID/ACTIVE/R32LEC/V1";

    const MAX_PUBLICATION_R32LED: usize =
        512 + MAX_BRANCH_R32I * (4 + 4096);

    impl BranchSelectorR32I {
        fn recover_disk_r32led(
            &mut self,
            publication: &std::path::Path,
            now: u64,
        ) -> Result<bool, MoneyError> {
            use std::io::Read;
            use sha2::{Digest, Sha256};

            if now == 0 {
                return Err(MoneyError::InvalidContext);
            }

            let file = std::fs::File::open(publication)
                .map_err(|_| MoneyError::InvalidContext)?;

            if !file.metadata()
                .map_err(|_| MoneyError::InvalidContext)?
                .is_file()
            {
                return Err(MoneyError::InvalidContext);
            }

            let mut bytes = Vec::new();

            file.take((MAX_PUBLICATION_R32LED + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|_| MoneyError::InvalidContext)?;

            if bytes.len() > MAX_PUBLICATION_R32LED
                || bytes.len() < 32
            {
                return Err(MoneyError::InvalidContext);
            }

            let end = bytes.len() - 32;
            let (body, checksum) = bytes.split_at(end);

            let expected = Sha256::digest(body);

            if &expected[..] != checksum {
                return Err(MoneyError::InvalidContext);
            }

            let mut cursor = 0usize;

            if take_r32lc(
                body, &mut cursor, MAGIC_R32LED.len()
            )? != MAGIC_R32LED {
                return Err(MoneyError::InvalidContext);
            }

            let network = array_r32lc::<32>(body, &mut cursor)?;
            let checkpoint = array_r32lc::<32>(body, &mut cursor)?;
            let anchor = array_r32lc::<32>(body, &mut cursor)?;

            if network != self.anchor.money.ledger.network
                || checkpoint != self.anchor.money.ledger.checkpoint
                || anchor != self.anchor.money.continuity.tip
            {
                return Err(MoneyError::InvalidContext);
            }

            let height = u64::from_be_bytes(
                array_r32lc::<8>(body, &mut cursor)?
            );

            let work = u128::from_be_bytes(
                array_r32lc::<16>(body, &mut cursor)?
            );

            let tip = array_r32lc::<32>(body, &mut cursor)?;
            let work_tip = array_r32lc::<32>(body, &mut cursor)?;

            let count = u32::from_be_bytes(
                array_r32lc::<4>(body, &mut cursor)?
            ) as usize;

            if count == 0 || count > MAX_BRANCH_R32I {
                return Err(MoneyError::InvalidContext);
            }

            let mut paths = Vec::with_capacity(count);

            for _ in 0..count {
                let length = u32::from_be_bytes(
                    array_r32lc::<4>(body, &mut cursor)?
                ) as usize;

                if length == 0 || length > 4096 {
                    return Err(MoneyError::InvalidContext);
                }

                let name = std::str::from_utf8(
                    take_r32lc(body, &mut cursor, length)?
                ).map_err(|_| MoneyError::InvalidContext)?;

                paths.push(std::path::PathBuf::from(name));
            }

            if cursor != body.len() {
                return Err(MoneyError::InvalidContext);
            }

            let candidate = self.validate_disk_r32le(
                &paths, now
            ).map_err(|_| MoneyError::InvalidContext)?;

            if candidate.money.height != height
                || candidate.cumulative_work() != work
                || candidate.money.continuity.tip != tip
                || candidate.work_tip != work_tip
            {
                return Err(MoneyError::InvalidContext);
            }

            if candidate.cumulative_work()
                < self.active.cumulative_work()
            {
                return Err(MoneyError::InvalidContext);
            }

            if candidate.cumulative_work()
                == self.active.cumulative_work()
            {
                if candidate != self.active {
                    return Err(MoneyError::InvalidContext);
                }

                return Ok(false);
            }

            self.active = candidate;
            Ok(true)
        }
    }


    // R32B5LE-E: experimental recovery selection.
    // Candidate paths are supplied by the caller.
    // No trusted persistent anti-rollback anchor yet.

    const MAX_PUBLICATIONS_R32LEE: usize = 32;

    impl BranchSelectorR32I {
        fn recover_best_r32lee(
            &mut self,
            publications: &[std::path::PathBuf],
            now: u64,
        ) -> Result<bool, MoneyError> {
            if now == 0
                || publications.is_empty()
                || publications.len() > MAX_PUBLICATIONS_R32LEE
            {
                return Err(MoneyError::InvalidContext);
            }

            let mut best = self.active.clone();
            let mut valid = false;
            let mut ambiguous = false;

            for publication in publications {
                let mut candidate = self.clone();

                if candidate.recover_disk_r32led(
                    publication, now
                ).is_err() {
                    continue;
                }

                valid = true;

                let work = candidate.active.cumulative_work();
                let best_work = best.cumulative_work();

                if work > best_work {
                    best = candidate.active;
                    ambiguous = false;
                } else if work == best_work
                    && candidate.active != best
                {
                    ambiguous = true;
                }
            }

            if !valid || ambiguous {
                return Err(MoneyError::InvalidContext);
            }

            if best == self.active {
                return Ok(false);
            }

            self.active = best;
            Ok(true)
        }
    }


    // R32B5LE-F: bounded publication discovery.
    // The directory must be controlled by the local node.
    // Persistent rollback protection remains a separate layer.

    const MAX_DIRECTORY_ENTRIES_R32LEF: usize = 4096;

    impl BranchSelectorR32I {
        fn discover_publications_r32lef(
            directory: &std::path::Path,
        ) -> Result<Vec<std::path::PathBuf>, MoneyError> {
            use std::fs;

            let metadata = fs::symlink_metadata(directory)
                .map_err(|_| MoneyError::InvalidContext)?;

            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
            {
                return Err(MoneyError::InvalidContext);
            }

            let root = fs::canonicalize(directory)
                .map_err(|_| MoneyError::InvalidContext)?;

            let entries = fs::read_dir(&root)
                .map_err(|_| MoneyError::InvalidContext)?;

            let mut paths = Vec::new();

            for (index, entry) in entries.enumerate() {
                if index >= MAX_DIRECTORY_ENTRIES_R32LEF {
                    return Err(MoneyError::InvalidContext);
                }

                let entry = entry
                    .map_err(|_| MoneyError::InvalidContext)?;

                let path = entry.path();

                if path.extension()
                    != Some(std::ffi::OsStr::new("nvm"))
                {
                    continue;
                }

                let kind = entry.file_type()
                    .map_err(|_| MoneyError::InvalidContext)?;

                if kind.is_symlink() || !kind.is_file() {
                    return Err(MoneyError::InvalidContext);
                }

                let canonical = fs::canonicalize(&path)
                    .map_err(|_| MoneyError::InvalidContext)?;

                if canonical.parent() != Some(root.as_path()) {
                    return Err(MoneyError::InvalidContext);
                }

                if paths.len() >= MAX_PUBLICATIONS_R32LEE {
                    return Err(MoneyError::InvalidContext);
                }

                paths.push(canonical);
            }

            paths.sort();

            if paths.is_empty() {
                return Err(MoneyError::InvalidContext);
            }

            Ok(paths)
        }

        fn recover_directory_r32lef(
            &mut self,
            directory: &std::path::Path,
            now: u64,
        ) -> Result<bool, MoneyError> {
            if now == 0 {
                return Err(MoneyError::InvalidContext);
            }

            let publications =
                Self::discover_publications_r32lef(directory)?;

            self.recover_best_r32lee(&publications, now)
        }
    }


    // R32B5LEG1: externally trusted recovery reference.
    // The caller must protect the reference independently.
    // This layer does not implement a trusted persistent store.

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TrustedRecoveryR32LEG1 {
        network: Id,
        checkpoint: Id,
        anchor: Id,
        height: u64,
        work_tip: Id,
        cumulative_work: u128,
    }

    impl TrustedRecoveryR32LEG1 {
        fn capture(selector: &BranchSelectorR32I) -> Self {
            Self {
                network: selector.anchor.money.ledger.network,
                checkpoint: selector.anchor.money.ledger.checkpoint,
                anchor: selector.anchor.work_tip,
                height: selector.active.money.height,
                work_tip: selector.active.work_tip,
                cumulative_work: selector.active.cumulative_work(),
            }
        }

        fn verify_exact(
            &self,
            selector: &BranchSelectorR32I,
        ) -> Result<(), MoneyError> {
            if self.network == [0; 32]
                || self.checkpoint == [0; 32]
                || self.anchor == [0; 32]
                || self.work_tip == [0; 32]
            {
                return Err(MoneyError::InvalidContext);
            }

            if *self != Self::capture(selector) {
                return Err(MoneyError::InvalidContext);
            }

            Ok(())
        }
    }

    impl BranchSelectorR32I {
        fn recover_trusted_r32leg1(
            &mut self,
            publication: &std::path::Path,
            reference: &TrustedRecoveryR32LEG1,
            now: u64,
        ) -> Result<bool, MoneyError> {
            let mut candidate = self.clone();

            candidate.recover_disk_r32led(
                publication, now
            )?;

            reference.verify_exact(&candidate)?;

            if candidate == *self {
                return Ok(false);
            }

            *self = candidate;
            Ok(true)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn fresh() -> GuardedSettlement { GuardedSettlement::new([90;32],[91;32],[92;32],100000).unwrap() }
        fn transition(reward: Option<Id>) -> Id { transition_id_r32d2([90;32],[91;32],[92;32],1,&[],reward) }
        fn nonce(s: &GuardedSettlement, t: Id, timestamp: u64, valid: bool) -> u64 {
            (0..1000000).find(|n| crate::difficulty::valid_legacy_work(&work_hash(s.work_tip,t,timestamp,s.next_bits(),*n),s.next_bits())==valid).unwrap()
        }
        #[test] fn r32b5f_bad_work_atomic() {
            let mut s=fresh(); let before=s.clone(); let n=nonce(&s,transition(None),100600,false);
            assert_eq!(s.apply([92;32],1,100600,100600,&[],None,n),Err(MoneyError::InvalidContext)); assert_eq!(s,before);
        }
        #[test] fn r32b5f_reward_failure_atomic() {
            let mut s=fresh(); let before=s.clone(); let n=nonce(&s,transition(None),100600,true);
            assert_eq!(s.apply([92;32],1,100600,100600,&[],None,n),Err(MoneyError::InvalidOutput)); assert_eq!(s,before);
        }
        #[test] fn r32b5f_future_timestamp_atomic() {
            let mut s=fresh(); let before=s.clone();
            assert_eq!(s.apply([92;32],1,100600,100000,&[],None,0),Err(MoneyError::InvalidContext)); assert_eq!(s,before);
        }
        #[test] fn r32b5f_timestamp_and_work_parent_bound() {
            let t=transition(None); assert_ne!(work_hash([92;32],t,100600,8,0),work_hash([92;32],t,100601,8,0));
            assert_ne!(work_hash([92;32],t,100600,8,0),work_hash([93;32],t,100600,8,0));
        }
        #[test]
        fn r32b5g_initial_work_zero() {
            assert_eq!(fresh().cumulative_work(), 0);
        }

        #[test]
        fn r32b5g_invalid_work_not_counted() {
            let mut s = fresh();
            let before = s.clone();
            let n = nonce(&s, transition(None), 100600, false);

            assert_eq!(
                s.apply([92;32],1,100600,100600,&[],None,n),
                Err(MoneyError::InvalidContext)
            );

            assert_eq!(s.cumulative_work(), 0);
            assert_eq!(s, before);
        }

        #[test]
        fn r32b5g_invalid_reward_not_counted() {
            let mut s = fresh();
            let before = s.clone();
            let n = nonce(&s, transition(None), 100600, true);

            assert_eq!(
                s.apply([92;32],1,100600,100600,&[],None,n),
                Err(MoneyError::InvalidOutput)
            );

            assert_eq!(s.cumulative_work(), 0);
            assert_eq!(s, before);
        }


        // R32B5H: cumulative work regression tests.

        fn reward_fixture_r32h() -> (HybridPaymentOutput, Scalar) {
            let amount = 5_000_000_000u64;
            let blind = Scalar::from(42u64);
            let bp = BulletproofGens::new(64, 1);
            let pc = PedersenGens::default();

            let (lo, c) = RangeProof::prove_single(
                &bp, &pc,
                &mut Transcript::new(b"NOVBIT-LOWER-V1"),
                amount, &blind, 64
            ).unwrap();

            let (hi, _) = RangeProof::prove_single(
                &bp, &pc,
                &mut Transcript::new(b"NOVBIT-UPPER-V1"),
                MAX_SUPPLY - amount, &(-blind), 64
            ).unwrap();

            let d = crate::hybrid_output_r16::CommittedOutput::new(
                HybridOwner::from_identity([7;32]).unwrap(),
                c.to_bytes()
            ).unwrap();

            let out = HybridPaymentOutput::new(
                d, lo.to_bytes(), hi.to_bytes()
            ).unwrap();

            (out, blind)
        }

        fn append_reward_r32h(
            s: &mut GuardedSettlement,
            height: u64,
            timestamp: u64,
        ) -> Result<(), MoneyError> {
            let parent = s.money.continuity.tip;
            let (out, blind) = reward_fixture_r32h();

            let id = canonical_reward_id_r32(
                [90;32], parent, height, &out.descriptor()
            ).unwrap();

            let t = transition_id_r32d2(
                [90;32], [91;32], parent,
                height, &[], Some(id)
            );

            let n = nonce(s, t, timestamp, true);

            s.apply(
                parent, height, timestamp, timestamp,
                &[], Some((id, &out, blind)), n
            )
        }

        #[test]
        fn r32b5h_multiple_blocks_exact_work() {
            let mut s = fresh();
            let mut expected = 0u128;

            for height in 1u64..=3 {
                let work = crate::difficulty::expected_work(
                    s.next_bits()
                ).unwrap();

                expected = expected.checked_add(work).unwrap();

                assert_eq!(
                    append_reward_r32h(
                        &mut s, height, 100000 + height * 600
                    ),
                    Ok(())
                );

                assert_eq!(s.cumulative_work(), expected);
                assert_eq!(s.difficulty.height(), height);
            }
        }

        #[test]
        fn r32b5h_overflow_atomic() {
            let mut s = fresh();

            // Artificial boundary state, test only.
            s.cumulative_work = u128::MAX;

            let before = s.clone();

            assert_eq!(
                append_reward_r32h(&mut s, 1, 100600),
                Err(MoneyError::InvalidContext)
            );

            assert_eq!(s, before);
            assert_eq!(s.cumulative_work(), u128::MAX);
        }

        #[test]
        fn r32b5h_replayed_block_no_extra_work() {
            let mut s = fresh();

            let (out, blind) = reward_fixture_r32h();

            let id = canonical_reward_id_r32(
                [90;32], [92;32], 1, &out.descriptor()
            ).unwrap();

            let t = transition(Some(id));
            let n = nonce(&s, t, 100600, true);

            assert_eq!(
                s.apply(
                    [92;32], 1, 100600, 100600,
                    &[], Some((id, &out, blind)), n
                ),
                Ok(())
            );

            let before = s.clone();
            let work = s.cumulative_work();

            assert_eq!(
                s.apply(
                    [92;32], 1, 100600, 100600,
                    &[], Some((id, &out, blind)), n
                ),
                Err(MoneyError::InvalidContext)
            );

            assert_eq!(s.cumulative_work(), work);
            assert_eq!(s, before);
        }


        fn selector_r32i() -> BranchSelectorR32I {
            BranchSelectorR32I::new(
                [90;32], [91;32], [92;32], 100000
            ).unwrap()
        }

        fn block_r32i<'a>(
            s: &GuardedSettlement,
            height: u64,
            timestamp: u64,
            out: &'a HybridPaymentOutput,
            blind: Scalar,
        ) -> BranchBlockR32I<'a> {
            let parent = s.money.continuity.tip;

            let id = canonical_reward_id_r32(
                [90;32], parent, height, &out.descriptor()
            ).unwrap();

            let t = transition_id_r32d2(
                [90;32], [91;32], parent,
                height, &[], Some(id)
            );

            BranchBlockR32I {
                parent,
                height,
                timestamp,
                transactions: &[],
                reward: Some((id, out, blind)),
                nonce: nonce(s, t, timestamp, true),
            }
        }

        #[test]
        fn r32b5i_empty_branch_no_change() {
            let mut s = selector_r32i();
            let before = s.clone();

            assert_eq!(s.consider(&[], 100600), Ok(false));
            assert_eq!(s, before);
        }

        #[test]
        fn r32b5i_valid_branch_adopted() {
            let mut s = selector_r32i();
            let (out, blind) = reward_fixture_r32h();

            let block = block_r32i(
                &s.anchor, 1, 100600, &out, blind
            );

            assert_eq!(s.consider(&[block], 100600), Ok(true));

            assert_eq!(s.active.difficulty.height(), 1);
            assert_eq!(s.active.money.issued, 5_000_000_000);
            assert!(s.active.cumulative_work() > 0);
        }

        #[test]
        fn r32b5i_equal_work_keeps_active() {
            let mut s = selector_r32i();
            let (out, blind) = reward_fixture_r32h();

            let a = block_r32i(
                &s.anchor, 1, 100600, &out, blind
            );

            assert_eq!(s.consider(&[a], 100601), Ok(true));

            let before = s.clone();

            let b = block_r32i(
                &s.anchor, 1, 100601, &out, blind
            );

            assert_eq!(s.consider(&[b], 100601), Ok(false));
            assert_eq!(s, before);
        }

        #[test]
        fn r32b5i_lower_work_rejected() {
            let mut s = selector_r32i();
            let (out, blind) = reward_fixture_r32h();

            let block = block_r32i(
                &s.anchor, 1, 100600, &out, blind
            );

            assert_eq!(s.consider(&[block], 100600), Ok(true));

            let before = s.clone();

            assert_eq!(s.consider(&[], 100600), Ok(false));
            assert_eq!(s, before);
        }

        #[test]
        fn r32b5i_invalid_work_atomic() {
            let mut s = selector_r32i();
            let before = s.clone();
            let (out, blind) = reward_fixture_r32h();

            let mut block = block_r32i(
                &s.anchor, 1, 100600, &out, blind
            );

            let id = block.reward.as_ref().unwrap().0;

            block.nonce = nonce(
                &s.anchor, transition(Some(id)), 100600, false
            );

            assert_eq!(
                s.consider(&[block], 100600),
                Err(MoneyError::InvalidContext)
            );

            assert_eq!(s, before);
        }

        #[test]
        fn r32b5i_invalid_suffix_atomic() {
            let mut s = selector_r32i();
            let (out, blind) = reward_fixture_r32h();

            let initial = block_r32i(
                &s.anchor, 1, 100600, &out, blind
            );

            assert_eq!(s.consider(&[initial], 101200), Ok(true));

            let before = s.clone();

            let first = block_r32i(
                &s.anchor, 1, 100600, &out, blind
            );

            let mut second = block_r32i(
                &s.active, 2, 101200, &out, blind
            );

            second.parent = [0;32];

            assert_eq!(
                s.consider(&[first, second], 101200),
                Err(MoneyError::InvalidContext)
            );

            assert_eq!(s, before);
        }

        #[test]
        fn r32b5i_more_work_adopted() {
            let mut s = selector_r32i();
            let (out, blind) = reward_fixture_r32h();

            let initial = block_r32i(
                &s.anchor, 1, 100600, &out, blind
            );

            assert_eq!(s.consider(&[initial], 101200), Ok(true));

            let old_work = s.active.cumulative_work();

            let first = block_r32i(
                &s.anchor, 1, 100601, &out, blind
            );

            let candidate = s.validate(
                std::slice::from_ref(&first), 101200
            ).unwrap();

            let second = block_r32i(
                &candidate, 2, 101200, &out, blind
            );

            assert_eq!(
                s.consider(&[first, second], 101200),
                Ok(true)
            );

            assert_eq!(s.active.difficulty.height(), 2);
            assert_eq!(s.active.money.issued, 10_000_000_000);
            assert!(s.active.cumulative_work() > old_work);
        }


        // R32B5J: monetary integrity during branch selection.

        fn reward_r32j(
            owner: u8,
            amount: u64,
        ) -> (HybridPaymentOutput, Scalar) {
            let blind = Scalar::from(42u64);
            let bp = BulletproofGens::new(64, 1);
            let pc = PedersenGens::default();

            let (lo, c) = RangeProof::prove_single(
                &bp, &pc,
                &mut Transcript::new(b"NOVBIT-LOWER-V1"),
                amount, &blind, 64
            ).unwrap();

            let (hi, _) = RangeProof::prove_single(
                &bp, &pc,
                &mut Transcript::new(b"NOVBIT-UPPER-V1"),
                MAX_SUPPLY - amount, &(-blind), 64
            ).unwrap();

            let descriptor =
                crate::hybrid_output_r16::CommittedOutput::new(
                    HybridOwner::from_identity([owner;32]).unwrap(),
                    c.to_bytes()
                ).unwrap();

            (
                HybridPaymentOutput::new(
                    descriptor,
                    lo.to_bytes(),
                    hi.to_bytes()
                ).unwrap(),
                blind
            )
        }

        #[test]
        fn r32b5j_reward_reorganization() {
            let mut s = selector_r32i();

            let (a, ba) = reward_r32j(7, 5_000_000_000);
            let (b, bb) = reward_r32j(8, 5_000_000_000);

            let first = block_r32i(
                &s.anchor, 1, 100600, &a, ba
            );

            let old_id = first.reward.as_ref().unwrap().0;

            assert_eq!(
                s.consider(&[first], 101200),
                Ok(true)
            );

            assert!(s.active.money.ledger.contains(&old_id));

            let alternative = block_r32i(
                &s.anchor, 1, 100601, &b, bb
            );

            let new_id = alternative.reward.as_ref().unwrap().0;

            assert_ne!(old_id, new_id);

            let candidate = s.validate(
                std::slice::from_ref(&alternative), 101200
            ).unwrap();

            let second = block_r32i(
                &candidate, 2, 101200, &b, bb
            );

            let second_id = second.reward.as_ref().unwrap().0;

            assert_eq!(
                s.consider(&[alternative, second], 101200),
                Ok(true)
            );

            assert!(!s.active.money.ledger.contains(&old_id));
            assert!(s.active.money.ledger.contains(&new_id));
            assert!(s.active.money.ledger.contains(&second_id));

            assert_eq!(s.active.money.ledger.active_count(), 2);
            assert_eq!(s.active.money.issued, 10_000_000_000);
        }

        #[test]
        fn r32b5j_reward_maturity_after_reorganization() {
            let mut s = selector_r32i();

            let (a, ba) = reward_r32j(7, 5_000_000_000);
            let (b, bb) = reward_r32j(8, 5_000_000_000);

            let old = block_r32i(
                &s.anchor, 1, 100600, &a, ba
            );

            let old_id = old.reward.as_ref().unwrap().0;

            assert_eq!(s.consider(&[old], 101200), Ok(true));

            let first = block_r32i(
                &s.anchor, 1, 100601, &b, bb
            );

            let new_id = first.reward.as_ref().unwrap().0;

            let candidate = s.validate(
                std::slice::from_ref(&first), 101200
            ).unwrap();

            let second = block_r32i(
                &candidate, 2, 101200, &b, bb
            );

            let second_id = second.reward.as_ref().unwrap().0;

            assert_eq!(
                s.consider(&[first, second], 101200),
                Ok(true)
            );

            assert!(!s.active.money.maturity.created.contains_key(&old_id));

            assert_eq!(
                s.active.money.maturity.created.get(&new_id),
                Some(&1u64)
            );

            assert_eq!(
                s.active.money.maturity.created.get(&second_id),
                Some(&2u64)
            );

            assert!(s.active.money.maturity.verify_spend(
                &new_id, 100
            ).is_err());

            assert!(s.active.money.maturity.verify_spend(
                &new_id, 101
            ).is_ok());

            assert!(s.active.money.maturity.verify_spend(
                &second_id, 101
            ).is_err());

            assert!(s.active.money.maturity.verify_spend(
                &second_id, 102
            ).is_ok());
        }

        #[test]
        fn r32b5j_inflation_branch_atomic() {
            let mut s = selector_r32i();

            let (valid, bv) = reward_r32j(7, 5_000_000_000);
            let (invalid, bi) = reward_r32j(8, 5_000_000_001);

            let old = block_r32i(
                &s.anchor, 1, 100600, &valid, bv
            );

            assert_eq!(s.consider(&[old], 101200), Ok(true));

            let before = s.clone();

            let first = block_r32i(
                &s.anchor, 1, 100600, &valid, bv
            );

            let second = block_r32i(
                &s.active, 2, 101200, &invalid, bi
            );

            assert_eq!(
                s.consider(&[first, second], 101200),
                Err(MoneyError::ConservationFailed)
            );

            assert_eq!(s, before);
        }

        #[test]
        fn r32b5j_missing_reward_branch_atomic() {
            let mut s = selector_r32i();

            let (out, blind) = reward_fixture_r32h();

            let first = block_r32i(
                &s.anchor, 1, 100600, &out, blind
            );

            assert_eq!(
                s.consider(&[first], 101200),
                Ok(true)
            );

            let before = s.clone();

            let first = block_r32i(
                &s.anchor, 1, 100600, &out, blind
            );

            let parent = s.active.money.continuity.tip;

            let t = transition_id_r32d2(
                [90;32], [91;32], parent, 2, &[], None
            );

            let second = BranchBlockR32I {
                parent,
                height: 2,
                timestamp: 101200,
                transactions: &[],
                reward: None,
                nonce: nonce(&s.active, t, 101200, true),
            };

            assert_eq!(
                s.consider(&[first, second], 101200),
                Err(MoneyError::InvalidOutput)
            );

            assert_eq!(s, before);
        }

        #[test]
        fn r32b5j_forged_reward_identifier_atomic() {
            let mut s = selector_r32i();

            let (out, blind) = reward_fixture_r32h();

            let before = s.clone();

            let fake = [255;32];

            let t = transition_id_r32d2(
                [90;32], [91;32], [92;32], 1, &[], Some(fake)
            );

            let block = BranchBlockR32I {
                parent: [92;32],
                height: 1,
                timestamp: 100600,
                transactions: &[],
                reward: Some((fake, &out, blind)),
                nonce: nonce(&s.anchor, t, 100600, true),
            };

            assert_eq!(
                s.consider(&[block], 100600),
                Err(MoneyError::InvalidOutput)
            );

            assert_eq!(s, before);
        }


        // R32B5K: signed transaction branch reorganization.
        // Test-only fixtures. No production keys or funds.

        fn payment_r32k(
            owner: HybridOwner,
            amount: u64,
        ) -> HybridPaymentOutput {
            let blind = Scalar::from(42u64);
            let bp = BulletproofGens::new(64, 1);
            let pc = PedersenGens::default();

            let (lo, commitment) = RangeProof::prove_single(
                &bp, &pc,
                &mut Transcript::new(b"NOVBIT-LOWER-V1"),
                amount, &blind, 64
            ).unwrap();

            let (hi, _) = RangeProof::prove_single(
                &bp, &pc,
                &mut Transcript::new(b"NOVBIT-UPPER-V1"),
                MAX_SUPPLY - amount, &(-blind), 64
            ).unwrap();

            HybridPaymentOutput::new(
                crate::hybrid_output_r16::CommittedOutput::new(
                    owner, commitment.to_bytes()
                ).unwrap(),
                lo.to_bytes(),
                hi.to_bytes()
            ).unwrap()
        }

        fn signed_block_r32k<'a>(
            state: &GuardedSettlement,
            height: u64,
            txs: &'a [HybridSignedTransaction],
            reward: &'a HybridPaymentOutput,
        ) -> BranchBlockR32I<'a> {
            let parent = state.money.continuity.tip;
            let timestamp = 100000 + height * 600;

            let reward_id = canonical_reward_id_r32(
                [90;32], parent, height,
                &reward.descriptor()
            ).unwrap();

            let ids: Vec<Id> = txs.iter()
                .map(|tx| tx.intent().intent_id().unwrap())
                .collect();

            let transition = transition_id_r32d2(
                [90;32], [91;32],
                parent, height, &ids, Some(reward_id)
            );

            BranchBlockR32I {
                parent,
                height,
                timestamp,
                transactions: txs,
                reward: Some((
                    reward_id,
                    reward,
                    Scalar::from(42u64)
                )),
                nonce: nonce(
                    state, transition, timestamp, true
                ),
            }
        }

        #[test]
        fn r32b5k_signed_branch_reorganization() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;

            use novbit_quantum_shield::quantum::generate_keys;

            use novbit_quantum_shield::hybrid_owner_r3::{
                SpendContext, authorize_spend,
            };

            const UNIT: u64 = 100_000_000;
            const REWARD: u64 = 50 * UNIT;

            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(
                &public
            ).unwrap();

            let (pa, _) = generate_keys().unwrap();
            let (pb, _) = generate_keys().unwrap();

            let recipient_a =
                HybridOwner::from_public_key(&pa).unwrap();

            let recipient_b =
                HybridOwner::from_public_key(&pb).unwrap();

            let reward = payment_r32k(owner, REWARD);

            let fee_reward =
                payment_r32k(owner, REWARD + UNIT);

            let mut s = selector_r32i();
            let mut common = s.anchor.clone();

            let mut prefix = Vec::new();

            let first = signed_block_r32k(
                &common, 1, &[], &reward
            );

            let input = first.reward.as_ref().unwrap().0;

            for height in 1..=100u64 {
                let block = signed_block_r32k(
                    &common, height, &[], &reward
                );

                common.apply(
                    block.parent,
                    block.height,
                    block.timestamp,
                    block.timestamp,
                    block.transactions,
                    block.reward,
                    block.nonce
                ).unwrap();

                prefix.push(block);
            }

            assert_eq!(common.money.height, 100);
            assert!(common.money.ledger.contains(&input));

            let make_tx = |recipient: HybridOwner| {
                let intent = HybridIntent::new(
                    [90;32],
                    [91;32],
                    vec![input],
                    vec![payment_r32k(
                        recipient, REWARD - UNIT
                    )],
                    UNIT
                ).unwrap();

                let context = SpendContext {
                    network: [90;32],
                    checkpoint: [91;32],
                    transaction: intent.intent_id().unwrap(),
                    input,
                    owner: owner.identity(),
                };

                let authorization = authorize_spend(
                    &context, &public, &secret
                ).unwrap();

                HybridSignedTransaction::new(
                    intent, vec![authorization]
                ).unwrap()
            };

            let tx_a = make_tx(recipient_a);
            let tx_b = make_tx(recipient_b);

            let output_a =
                tx_a.intent().output_records().unwrap()[0].id;

            let output_b =
                tx_b.intent().output_records().unwrap()[0].id;

            assert_ne!(output_a, output_b);

            let block_a = signed_block_r32k(
                &common,
                101,
                std::slice::from_ref(&tx_a),
                &fee_reward
            );

            let reward_a = block_a.reward.as_ref().unwrap().0;

            let mut branch_a: Vec<_> = prefix.iter()
                .map(|b| BranchBlockR32I {
                    parent: b.parent,
                    height: b.height,
                    timestamp: b.timestamp,
                    transactions: b.transactions,
                    reward: b.reward,
                    nonce: b.nonce,
                })
                .collect();

            branch_a.push(block_a);

            assert_eq!(
                s.consider(&branch_a, 161200),
                Ok(true)
            );

            assert!(!s.active.money.ledger.contains(&input));
            assert!(s.active.money.ledger.contains(&output_a));
            assert!(s.active.money.ledger.contains(&reward_a));
            assert!(!s.active.money.ledger.contains(&output_b));

            let before = s.clone();

            let block_b = signed_block_r32k(
                &common,
                101,
                std::slice::from_ref(&tx_b),
                &fee_reward
            );

            let reward_b = block_b.reward.as_ref().unwrap().0;

            prefix.push(block_b);

            // Equal work must not replace the active branch.
            assert_eq!(
                s.consider(&prefix, 161200),
                Ok(false)
            );

            assert_eq!(s, before);

            let last = prefix.last().unwrap();

            let mut candidate = common.clone();

            candidate.apply(
                last.parent,
                last.height,
                last.timestamp,
                last.timestamp,
                last.transactions,
                last.reward,
                last.nonce
            ).unwrap();

            // The competing transaction already consumed input.
            let replay = signed_block_r32k(
                &candidate,
                102,
                std::slice::from_ref(&tx_a),
                &fee_reward
            );

            prefix.push(replay);

            assert_eq!(
                s.consider(&prefix, 161200),
                Err(MoneyError::InvalidAuthorization)
            );

            assert_eq!(s, before);

            // Remove only the invalid test fixture.
            prefix.pop().unwrap();

            let successor = signed_block_r32k(
                &candidate, 102, &[], &reward
            );

            let reward_c =
                successor.reward.as_ref().unwrap().0;

            prefix.push(successor);

            assert_eq!(
                s.consider(&prefix, 161200),
                Ok(true)
            );

            assert_eq!(s.active.money.height, 102);

            assert!(!s.active.money.ledger.contains(&input));
            assert!(!s.active.money.ledger.contains(&output_a));
            assert!(s.active.money.ledger.contains(&output_b));

            assert!(s.active.money.ledger.contains(&reward_b));
            assert!(s.active.money.ledger.contains(&reward_c));

            assert_eq!(
                s.active.money.issued,
                102 * REWARD
            );

            assert_eq!(
                s.active.money.ledger.active_count(),
                102
            );

            assert_eq!(
                s.active.money.ledger.active
                    .get(&reward_b).unwrap().1,
                fee_reward.descriptor().commitment()
            );

            assert!(!s.active.money.maturity.created
                .contains_key(&input));

            assert_eq!(
                s.active.money.maturity.created.get(&reward_b),
                Some(&101u64)
            );

            assert!(
                s.active.cumulative_work()
                    > before.active.cumulative_work()
            );
        }



        // R32B5LC3: block codec regression tests.

        fn fixture_r32lc() -> Vec<u8> {
            let state = GuardedSettlement::new(
                [90;32], [91;32], [92;32], 100000
            ).unwrap();

            let (reward, _) = reward_fixture_r32h();

            let block = signed_block_r32k(
                &state, 1, &[], &reward
            );

            encode_block_r32lc(&block).unwrap()
        }

        #[test]
        fn r32b5lc_roundtrip() {
            let bytes = fixture_r32lc();

            let restored = OwnedBlockR32LC::decode(
                &bytes
            ).unwrap();

            assert_eq!(
                encode_block_r32lc(&restored.borrowed()).unwrap(),
                bytes
            );
        }

        #[test]
        fn r32b5lc_valid_replay() {
            let bytes = fixture_r32lc();

            let restored = OwnedBlockR32LC::decode(
                &bytes
            ).unwrap();

            let selector = BranchSelectorR32I::new(
                [90;32], [91;32], [92;32], 100000
            ).unwrap();

            let state = selector.validate(
                &[restored.borrowed()], 100600
            ).unwrap();

            assert_eq!(state.money.height, 1);
            assert!(state.cumulative_work() > 0);
        }

        #[test]
        fn r32b5lc_truncated() {
            let bytes = fixture_r32lc();

            for n in 0..bytes.len() {
                assert!(
                    OwnedBlockR32LC::decode(&bytes[..n]).is_err()
                );
            }
        }

        #[test]
        fn r32b5lc_trailing_data() {
            let mut bytes = fixture_r32lc();
            bytes.push(0);

            assert!(OwnedBlockR32LC::decode(&bytes).is_err());
        }

        #[test]
        fn r32b5lc_wrong_domain() {
            let mut bytes = fixture_r32lc();
            bytes[0] ^= 1;

            assert!(OwnedBlockR32LC::decode(&bytes).is_err());
        }

        #[test]
        fn r32b5lc_oversized() {
            let bytes = vec![0; MAX_BLOCK_BYTES_R32LC + 1];

            assert!(OwnedBlockR32LC::decode(&bytes).is_err());
        }

        #[test]
        fn r32b5lc_invalid_count() {
            let mut bytes = fixture_r32lc();

            let offset = MAGIC_R32LC.len() + 32 + 24;

            bytes[offset..offset + 4]
                .copy_from_slice(&u32::MAX.to_be_bytes());

            assert!(OwnedBlockR32LC::decode(&bytes).is_err());
        }

        #[test]
        fn r32b5lc_invalid_reward_flag() {
            let mut bytes = fixture_r32lc();

            let offset = MAGIC_R32LC.len() + 32 + 24 + 4;
            bytes[offset] = 2;

            assert!(OwnedBlockR32LC::decode(&bytes).is_err());
        }

        #[test]
        fn r32b5lc_noncanonical_scalar() {
            let mut bytes = fixture_r32lc();
            let end = bytes.len();

            bytes[end - 32..].fill(255);

            assert!(OwnedBlockR32LC::decode(&bytes).is_err());
        }

        #[test]
        fn r32b5lc_wrong_parent_replay() {
            let mut bytes = fixture_r32lc();

            bytes[MAGIC_R32LC.len()] ^= 1;

            let restored = OwnedBlockR32LC::decode(
                &bytes
            ).unwrap();

            let selector = BranchSelectorR32I::new(
                [90;32], [91;32], [92;32], 100000
            ).unwrap();

            assert!(selector.validate(
                &[restored.borrowed()], 100600
            ).is_err());
        }



        // R32B5LD2: immutable storage tests.

        struct TempStoreR32LD(std::path::PathBuf);

        impl TempStoreR32LD {
            fn new() -> Self {
                use std::sync::atomic::{
                    AtomicU64, Ordering
                };

                static NEXT: AtomicU64 =
                    AtomicU64::new(0);

                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();

                let path = std::env::temp_dir().join(
                    format!(
                        "novbit-r32ld-{}-{}-{}",
                        std::process::id(),
                        stamp,
                        NEXT.fetch_add(1, Ordering::Relaxed)
                    )
                );

                std::fs::create_dir(&path).unwrap();

                Self(path)
            }

            fn block(&self) -> std::path::PathBuf {
                self.0.join("block.nvb")
            }
        }

        impl Drop for TempStoreR32LD {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn parent_r32ld() -> GuardedSettlement {
            GuardedSettlement::new(
                [90;32], [91;32], [92;32], 100000
            ).unwrap()
        }

        fn fixture_r32ld() -> OwnedBlockR32LC {
            OwnedBlockR32LC::decode(
                &fixture_r32lc()
            ).unwrap()
        }

        #[test]
        fn r32b5ld2_save_restore() {
            let directory = TempStoreR32LD::new();
            let path = directory.block();

            let parent = parent_r32ld();
            let block = fixture_r32ld();

            let saved = save_new_block_r32ld(
                &path, &parent,
                &block.borrowed(), 100600
            ).unwrap();

            let (restored, state) = load_block_r32ld(
                &path, &parent, 100600
            ).unwrap();

            assert_eq!(saved, state);
            assert_eq!(state.money.height, 1);

            assert_eq!(
                encode_block_r32lc(&restored.borrowed()).unwrap(),
                encode_block_r32lc(&block.borrowed()).unwrap()
            );
        }

        #[test]
        fn r32b5ld2_no_overwrite() {
            let directory = TempStoreR32LD::new();
            let path = directory.block();

            let parent = parent_r32ld();
            let block = fixture_r32ld();

            save_new_block_r32ld(
                &path, &parent,
                &block.borrowed(), 100600
            ).unwrap();

            let before = std::fs::read(&path).unwrap();

            assert!(matches!(
                save_new_block_r32ld(
                    &path, &parent,
                    &block.borrowed(), 100600
                ),
                Err(StoreErrorR32LD::Exists)
            ));

            assert_eq!(
                std::fs::read(&path).unwrap(),
                before
            );
        }

        #[test]
        fn r32b5ld2_corrupted_checksum() {
            let block = fixture_r32ld();

            let mut bytes = pack_r32ld(
                &block.borrowed()
            ).unwrap();

            let end = bytes.len();
            bytes[end - 1] ^= 1;

            assert!(matches!(
                unpack_r32ld(&bytes),
                Err(StoreErrorR32LD::Integrity)
            ));
        }

        #[test]
        fn r32b5ld2_truncated_file() {
            let block = fixture_r32ld();

            let mut bytes = pack_r32ld(
                &block.borrowed()
            ).unwrap();

            bytes.pop();

            assert!(unpack_r32ld(&bytes).is_err());
        }

        #[test]
        fn r32b5ld2_trailing_file_data() {
            let block = fixture_r32ld();

            let mut bytes = pack_r32ld(
                &block.borrowed()
            ).unwrap();

            bytes.push(0);

            assert!(unpack_r32ld(&bytes).is_err());
        }

        #[test]
        fn r32b5ld2_oversized_file() {
            let directory = TempStoreR32LD::new();
            let path = directory.block();

            let file = std::fs::File::create(
                &path
            ).unwrap();

            file.set_len(
                MAX_FILE_R32LD as u64 + 1
            ).unwrap();

            drop(file);

            assert!(matches!(
                load_block_r32ld(
                    &path, &parent_r32ld(), 100600
                ),
                Err(StoreErrorR32LD::Limit)
            ));
        }

        #[test]
        fn r32b5ld2_wrong_parent_rejected() {
            let directory = TempStoreR32LD::new();
            let path = directory.block();

            let mut block = fixture_r32ld();
            block.parent[0] ^= 1;

            assert!(matches!(
                save_new_block_r32ld(
                    &path, &parent_r32ld(),
                    &block.borrowed(), 100600
                ),
                Err(StoreErrorR32LD::Consensus)
            ));

            assert!(!path.exists());
        }

        #[test]
        fn r32b5ld2_valid_checksum_invalid_consensus() {
            let directory = TempStoreR32LD::new();
            let path = directory.block();

            let mut block = fixture_r32ld();
            block.parent[0] ^= 1;

            let bytes = pack_r32ld(
                &block.borrowed()
            ).unwrap();

            assert!(unpack_r32ld(&bytes).is_ok());

            std::fs::write(&path, bytes).unwrap();

            assert!(matches!(
                load_block_r32ld(
                    &path, &parent_r32ld(), 100600
                ),
                Err(StoreErrorR32LD::Consensus)
            ));
        }

        #[test]
        fn r32b5ld2_pending_file_not_published() {
            let directory = TempStoreR32LD::new();
            let path = directory.block();

            let pending = directory.0.join(
                "block.nvb.pending-r32ld"
            );

            std::fs::write(&pending, b"incomplete")
                .unwrap();

            assert!(load_block_r32ld(
                &path, &parent_r32ld(), 100600
            ).is_err());

            let block = fixture_r32ld();

            assert!(matches!(
                save_new_block_r32ld(
                    &path, &parent_r32ld(),
                    &block.borrowed(), 100600
                ),
                Err(StoreErrorR32LD::Exists)
            ));

            assert!(!path.exists());

            assert_eq!(
                std::fs::read(&pending).unwrap(),
                b"incomplete"
            );
        }

        #[test]
        fn r32b5ld2_parent_state_unchanged() {
            let directory = TempStoreR32LD::new();
            let path = directory.block();

            let parent = parent_r32ld();
            let before = parent.clone();

            let block = fixture_r32ld();

            save_new_block_r32ld(
                &path, &parent,
                &block.borrowed(), 100600
            ).unwrap();

            assert_eq!(parent, before);

            load_block_r32ld(
                &path, &parent, 100600
            ).unwrap();

            assert_eq!(parent, before);
        }


        fn selector_r32le() -> BranchSelectorR32I {
            BranchSelectorR32I::new(
                [90;32], [91;32], [92;32], 100000
            ).unwrap()
        }

        fn stored_chain_r32le(
            directory: &TempStoreR32LD,
            count: u64,
        ) -> Vec<std::path::PathBuf> {
            let mut state = parent_r32ld();
            let (reward, _) = reward_fixture_r32h();
            let mut paths = Vec::new();

            for height in 1..=count {
                let block = signed_block_r32k(
                    &state, height, &[], &reward
                );

                let path = directory.0.join(
                    format!("block-{}.nvb", height)
                );

                state = save_new_block_r32ld(
                    &path, &state, &block,
                    100000 + count * 600
                ).unwrap();

                paths.push(path);
            }

            paths
        }

        #[test]
        fn r32b5leb_valid_disk_branch() {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 2);
            let mut selector = selector_r32le();

            assert!(selector.consider_disk_r32le(
                &paths, 101200
            ).unwrap());

            assert_eq!(selector.active.money.height, 2);
            assert!(selector.active.cumulative_work() > 0);
        }

        #[test]
        fn r32b5leb_empty_branch() {
            let mut selector = selector_r32le();
            let before = selector.clone();

            assert!(!selector.consider_disk_r32le(
                &[], 100600
            ).unwrap());

            assert_eq!(selector, before);
        }

        #[test]
        fn r32b5leb_equal_work_preserved() {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 1);
            let mut selector = selector_r32le();

            assert!(selector.consider_disk_r32le(
                &paths, 100600
            ).unwrap());

            let before = selector.clone();

            assert!(!selector.consider_disk_r32le(
                &paths, 100600
            ).unwrap());

            assert_eq!(selector, before);
        }

        #[test]
        fn r32b5leb_lower_work_preserved() {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 2);
            let mut selector = selector_r32le();

            selector.consider_disk_r32le(
                &paths, 101200
            ).unwrap();

            let before = selector.clone();

            assert!(!selector.consider_disk_r32le(
                &paths[..1], 101200
            ).unwrap());

            assert_eq!(selector, before);
        }

        #[test]
        fn r32b5leb_missing_suffix_atomic() {
            let directory = TempStoreR32LD::new();
            let mut paths = stored_chain_r32le(&directory, 1);
            let mut selector = selector_r32le();
            let before = selector.clone();

            paths.push(directory.0.join("missing.nvb"));

            assert!(selector.consider_disk_r32le(
                &paths, 101200
            ).is_err());

            assert_eq!(selector, before);
        }

        #[test]
        fn r32b5leb_corrupted_suffix_atomic() {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 2);
            let mut selector = selector_r32le();

            selector.consider_disk_r32le(
                &paths[..1], 101200
            ).unwrap();

            let before = selector.clone();
            let mut bytes = std::fs::read(&paths[1]).unwrap();

            let last = bytes.len() - 1;
            bytes[last] ^= 1;

            std::fs::write(&paths[1], bytes).unwrap();

            assert!(matches!(
                selector.consider_disk_r32le(&paths, 101200),
                Err(StoreErrorR32LD::Integrity)
            ));

            assert_eq!(selector, before);
        }

        #[test]
        fn r32b5leb_wrong_order_atomic() {
            let directory = TempStoreR32LD::new();
            let mut paths = stored_chain_r32le(&directory, 2);
            let mut selector = selector_r32le();
            let before = selector.clone();

            paths.reverse();

            assert!(matches!(
                selector.consider_disk_r32le(&paths, 101200),
                Err(StoreErrorR32LD::Consensus)
            ));

            assert_eq!(selector, before);
        }

        #[test]
        fn r32b5leb_duplicate_block_atomic() {
            let directory = TempStoreR32LD::new();
            let mut paths = stored_chain_r32le(&directory, 1);
            let mut selector = selector_r32le();
            let before = selector.clone();

            paths.push(paths[0].clone());

            assert!(matches!(
                selector.consider_disk_r32le(&paths, 101200),
                Err(StoreErrorR32LD::Consensus)
            ));

            assert_eq!(selector, before);
        }

        #[test]
        fn r32b5leb_more_work_adopted() {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 3);
            let mut selector = selector_r32le();

            selector.consider_disk_r32le(
                &paths[..1], 101800
            ).unwrap();

            let work = selector.active.cumulative_work();

            assert!(selector.consider_disk_r32le(
                &paths, 101800
            ).unwrap());

            assert_eq!(selector.active.money.height, 3);
            assert!(selector.active.cumulative_work() > work);
        }

        #[test]
        fn r32b5leb_branch_limit() {
            let mut selector = selector_r32le();
            let before = selector.clone();

            let paths = vec![
                std::path::PathBuf::from("unused.nvb");
                MAX_BRANCH_R32I + 1
            ];

            assert!(matches!(
                selector.consider_disk_r32le(&paths, 101200),
                Err(StoreErrorR32LD::Limit)
            ));

            assert_eq!(selector, before);
        }

        #[test]
        fn r32b5lec_valid_publication() {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 2);
            let mut selector = selector_r32le();

            let publication = directory.0.join("active-1.nvm");

            assert!(selector.publish_disk_r32lec(
                &paths, &publication, 101200
            ).unwrap());

            assert!(publication.is_file());
            assert_eq!(selector.active.money.height, 2);
            assert!(selector.active.cumulative_work() > 0);
        }

        #[test]
        fn r32b5lec_previous_publication_preserved() {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 2);
            let mut selector = selector_r32le();

            let first = directory.0.join("active-1.nvm");
            let second = directory.0.join("active-2.nvm");

            assert!(selector.publish_disk_r32lec(
                &paths[..1], &first, 101200
            ).unwrap());

            let original = std::fs::read(&first).unwrap();

            assert!(selector.publish_disk_r32lec(
                &paths, &second, 101200
            ).unwrap());

            assert_eq!(
                std::fs::read(&first).unwrap(), original
            );

            assert!(second.is_file());
            assert_eq!(selector.active.money.height, 2);
        }

        #[test]
        fn r32b5lec_existing_target_rejected() {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 1);
            let mut selector = selector_r32le();
            let before = selector.clone();

            let publication = directory.0.join("active.nvm");

            std::fs::write(&publication, b"preserve").unwrap();

            assert!(selector.publish_disk_r32lec(
                &paths, &publication, 100600
            ).is_err());

            assert_eq!(selector, before);

            assert_eq!(
                std::fs::read(&publication).unwrap(),
                b"preserve"
            );
        }

        #[test]
        fn r32b5lec_missing_block_atomic() {
            let directory = TempStoreR32LD::new();
            let mut paths = stored_chain_r32le(&directory, 1);
            let mut selector = selector_r32le();
            let before = selector.clone();

            paths.push(directory.0.join("missing.nvb"));

            let publication = directory.0.join("active.nvm");

            assert!(selector.publish_disk_r32lec(
                &paths, &publication, 101200
            ).is_err());

            assert_eq!(selector, before);
            assert!(!publication.exists());
        }

        #[test]
        fn r32b5lec_equal_work_no_publication() {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 1);
            let mut selector = selector_r32le();

            let first = directory.0.join("active-1.nvm");
            let second = directory.0.join("active-2.nvm");

            assert!(selector.publish_disk_r32lec(
                &paths, &first, 100600
            ).unwrap());

            let before = selector.clone();

            assert!(!selector.publish_disk_r32lec(
                &paths, &second, 100600
            ).unwrap());

            assert_eq!(selector, before);
            assert!(!second.exists());
        }

        fn fixture_r32led() -> (
            TempStoreR32LD,
            Vec<std::path::PathBuf>,
            std::path::PathBuf,
            BranchSelectorR32I,
        ) {
            let directory = TempStoreR32LD::new();
            let paths = stored_chain_r32le(&directory, 2);
            let publication = directory.0.join("active.nvm");
            let mut selector = selector_r32le();

            assert!(selector.publish_disk_r32lec(
                &paths, &publication, 101200
            ).unwrap());

            (directory, paths, publication, selector)
        }

        fn rewrite_r32led(
            path: &std::path::Path,
            offset: usize,
        ) {
            use sha2::{Digest, Sha256};

            let mut bytes = std::fs::read(path).unwrap();
            bytes.truncate(bytes.len() - 32);
            bytes[offset] ^= 1;

            let digest = Sha256::digest(&bytes);
            bytes.extend_from_slice(&digest);

            std::fs::write(path, bytes).unwrap();
        }

        #[test]
        fn r32b5led_valid_recovery() {
            let (_dir, _, publication, original) =
                fixture_r32led();

            let mut restored = selector_r32le();

            assert!(restored.recover_disk_r32led(
                &publication, 101200
            ).unwrap());

            assert_eq!(restored, original);
        }

        #[test]
        fn r32b5led_truncated_publication() {
            let (_dir, _, publication, _) = fixture_r32led();
            let mut bytes = std::fs::read(&publication).unwrap();

            bytes.truncate(bytes.len() - 1);
            std::fs::write(&publication, bytes).unwrap();

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_disk_r32led(
                &publication, 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5led_corrupted_checksum() {
            let (_dir, _, publication, _) = fixture_r32led();
            let mut bytes = std::fs::read(&publication).unwrap();

            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            std::fs::write(&publication, bytes).unwrap();

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_disk_r32led(
                &publication, 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5led_wrong_network() {
            let (_dir, _, publication, _) = fixture_r32led();

            rewrite_r32led(&publication, MAGIC_R32LED.len());

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_disk_r32led(
                &publication, 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5led_forged_height() {
            let (_dir, _, publication, _) = fixture_r32led();

            rewrite_r32led(
                &publication, MAGIC_R32LED.len() + 96 + 7
            );

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_disk_r32led(
                &publication, 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5led_forged_work() {
            let (_dir, _, publication, _) = fixture_r32led();

            rewrite_r32led(
                &publication, MAGIC_R32LED.len() + 96 + 8 + 15
            );

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_disk_r32led(
                &publication, 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5led_missing_block() {
            let (_dir, paths, publication, _) =
                fixture_r32led();

            std::fs::remove_file(&paths[1]).unwrap();

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_disk_r32led(
                &publication, 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5led_corrupted_block() {
            let (_dir, paths, publication, _) =
                fixture_r32led();

            let mut bytes = std::fs::read(&paths[1]).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            std::fs::write(&paths[1], bytes).unwrap();

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_disk_r32led(
                &publication, 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5led_rollback_rejected() {
            let (directory, paths, _, mut current) =
                fixture_r32led();

            let older = directory.0.join("older.nvm");
            let mut first = selector_r32le();

            assert!(first.publish_disk_r32lec(
                &paths[..1], &older, 101200
            ).unwrap());

            let before = current.clone();

            assert!(current.recover_disk_r32led(
                &older, 101200
            ).is_err());

            assert_eq!(current, before);
        }

        #[test]
        fn r32b5led_idempotent_recovery() {
            let (_dir, _, publication, mut current) =
                fixture_r32led();

            let before = current.clone();

            assert_eq!(current.recover_disk_r32led(
                &publication, 101200
            ), Ok(false));

            assert_eq!(current, before);
        }


        #[test]
        fn r32b5lee_valid_publication() {
            let (_dir, _, publication, original) =
                fixture_r32led();

            let mut restored = selector_r32le();

            assert_eq!(restored.recover_best_r32lee(
                &[publication], 101200
            ), Ok(true));

            assert_eq!(restored, original);
        }

        #[test]
        fn r32b5lee_highest_work_selected() {
            let (directory, paths, latest, original) =
                fixture_r32led();

            let older = directory.0.join("older.nvm");
            let mut first = selector_r32le();

            assert!(first.publish_disk_r32lec(
                &paths[..1], &older, 101200
            ).unwrap());

            for publications in [
                vec![older.clone(), latest.clone()],
                vec![latest.clone(), older.clone()],
            ] {
                let mut restored = selector_r32le();

                assert_eq!(restored.recover_best_r32lee(
                    &publications, 101200
                ), Ok(true));

                assert_eq!(restored, original);
            }
        }

        #[test]
        fn r32b5lee_incomplete_publication_ignored() {
            let (directory, _, publication, original) =
                fixture_r32led();

            let incomplete = directory.0.join("incomplete.nvm");

            std::fs::write(
                &incomplete, b"partial publication"
            ).unwrap();

            let mut restored = selector_r32le();

            assert_eq!(restored.recover_best_r32lee(
                &[incomplete, publication], 101200
            ), Ok(true));

            assert_eq!(restored, original);
        }

        #[test]
        fn r32b5lee_missing_publication_ignored() {
            let (directory, _, publication, original) =
                fixture_r32led();

            let missing = directory.0.join("missing.nvm");
            let mut restored = selector_r32le();

            assert_eq!(restored.recover_best_r32lee(
                &[missing, publication], 101200
            ), Ok(true));

            assert_eq!(restored, original);
        }

        #[test]
        fn r32b5lee_all_invalid_atomic() {
            let (directory, _, publication, _) =
                fixture_r32led();

            std::fs::write(
                &publication, b"invalid"
            ).unwrap();

            let missing = directory.0.join("missing.nvm");

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_best_r32lee(
                &[publication, missing], 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5lee_older_state_rejected() {
            let (directory, paths, _, mut current) =
                fixture_r32led();

            let older = directory.0.join("older.nvm");
            let mut first = selector_r32le();

            assert!(first.publish_disk_r32lec(
                &paths[..1], &older, 101200
            ).unwrap());

            let before = current.clone();

            assert!(current.recover_best_r32lee(
                &[older], 101200
            ).is_err());

            assert_eq!(current, before);
        }

        #[test]
        fn r32b5lee_duplicate_publication_idempotent() {
            let (_dir, _, publication, mut current) =
                fixture_r32led();

            let before = current.clone();

            assert_eq!(current.recover_best_r32lee(
                &[publication.clone(), publication],
                101200
            ), Ok(false));

            assert_eq!(current, before);
        }

        #[test]
        fn r32b5lee_limits_atomic() {
            let mut current = selector_r32le();
            let before = current.clone();

            assert!(current.recover_best_r32lee(
                &[], 101200
            ).is_err());

            let paths = vec![
                std::path::PathBuf::from("invalid.nvm");
                MAX_PUBLICATIONS_R32LEE + 1
            ];

            assert!(current.recover_best_r32lee(
                &paths, 101200
            ).is_err());

            assert!(current.recover_best_r32lee(
                &paths[..1], 0
            ).is_err());

            assert_eq!(current, before);
        }


        #[test]
        fn r32b5lef_valid_discovery() {
            let (directory, _, publication, _) =
                fixture_r32led();

            let paths =
                BranchSelectorR32I::discover_publications_r32lef(
                    &directory.0
                ).unwrap();

            assert_eq!(paths.len(), 1);
            assert_eq!(
                paths[0],
                std::fs::canonicalize(publication).unwrap()
            );
        }

        #[test]
        fn r32b5lef_automatic_recovery() {
            let (directory, _, _, original) =
                fixture_r32led();

            let mut restored = selector_r32le();

            assert_eq!(
                restored.recover_directory_r32lef(
                    &directory.0, 101200
                ),
                Ok(true)
            );

            assert_eq!(restored, original);
        }

        #[test]
        fn r32b5lef_temporary_files_ignored() {
            let (directory, _, _, original) =
                fixture_r32led();

            std::fs::write(
                directory.0.join("active.nvm.tmp"),
                b"incomplete"
            ).unwrap();

            let mut restored = selector_r32le();

            assert_eq!(
                restored.recover_directory_r32lef(
                    &directory.0, 101200
                ),
                Ok(true)
            );

            assert_eq!(restored, original);
        }

        #[test]
        fn r32b5lef_invalid_publication_ignored() {
            let (directory, _, _, original) =
                fixture_r32led();

            std::fs::write(
                directory.0.join("invalid.nvm"),
                b"invalid"
            ).unwrap();

            let mut restored = selector_r32le();

            assert_eq!(
                restored.recover_directory_r32lef(
                    &directory.0, 101200
                ),
                Ok(true)
            );

            assert_eq!(restored, original);
        }

        #[test]
        fn r32b5lef_empty_directory_atomic() {
            let directory = TempStoreR32LD::new();

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(
                restored.recover_directory_r32lef(
                    &directory.0, 101200
                ).is_err()
            );

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5lef_missing_directory_atomic() {
            let directory = TempStoreR32LD::new();
            let missing = directory.0.join("missing");

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(
                restored.recover_directory_r32lef(
                    &missing, 101200
                ).is_err()
            );

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5lef_directory_disguised_as_file() {
            let (directory, _, _, _) = fixture_r32led();

            std::fs::create_dir(
                directory.0.join("fake.nvm")
            ).unwrap();

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(
                restored.recover_directory_r32lef(
                    &directory.0, 101200
                ).is_err()
            );

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5lef_publication_limit_atomic() {
            let directory = TempStoreR32LD::new();

            for index in 0..=MAX_PUBLICATIONS_R32LEE {
                std::fs::write(
                    directory.0.join(
                        format!("publication-{}.nvm", index)
                    ),
                    b"invalid"
                ).unwrap();
            }

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(
                restored.recover_directory_r32lef(
                    &directory.0, 101200
                ).is_err()
            );

            assert_eq!(restored, before);
        }



        // R32B5LEG2A: actual independent process restart.
        // Test-only reference transfer, not a trusted production store.

        fn encode_reference_r32leg2a(
            reference: &TrustedRecoveryR32LEG1
        ) -> Vec<u8> {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&reference.network);
            bytes.extend_from_slice(&reference.checkpoint);
            bytes.extend_from_slice(&reference.anchor);
            bytes.extend_from_slice(&reference.height.to_be_bytes());
            bytes.extend_from_slice(&reference.work_tip);
            bytes.extend_from_slice(
                &reference.cumulative_work.to_be_bytes()
            );
            bytes
        }

        fn decode_reference_r32leg2a(
            bytes: &[u8]
        ) -> TrustedRecoveryR32LEG1 {
            assert_eq!(bytes.len(), 152);

            TrustedRecoveryR32LEG1 {
                network: bytes[0..32].try_into().unwrap(),
                checkpoint: bytes[32..64].try_into().unwrap(),
                anchor: bytes[64..96].try_into().unwrap(),
                height: u64::from_be_bytes(
                    bytes[96..104].try_into().unwrap()
                ),
                work_tip: bytes[104..136].try_into().unwrap(),
                cumulative_work: u128::from_be_bytes(
                    bytes[136..152].try_into().unwrap()
                ),
            }
        }

        fn write_new_r32leg2a(
            path: &std::path::Path,
            bytes: &[u8]
        ) {
            use std::io::Write;

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .unwrap();

            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
        }

        #[test]
        fn r32b5leg2a_process_worker() {
            let mode = match std::env::var("NOVBIT_G2A_MODE") {
                Ok(value) => value,
                Err(_) => return,
            };

            let root = std::path::PathBuf::from(
                std::env::var_os("NOVBIT_G2A_ROOT").unwrap()
            );

            let publication = root.join("active.nvm");
            let older = root.join("older.nvm");
            let reference_path = root.join("reference.test");

            if mode == "write" {
                let mut state = parent_r32ld();
                let (reward, _) = reward_fixture_r32h();
                let mut paths = Vec::new();

                for height in 1..=2u64 {
                    let block = signed_block_r32k(
                        &state, height, &[], &reward
                    );

                    let path = root.join(
                        format!("block-{}.nvb", height)
                    );

                    state = save_new_block_r32ld(
                        &path, &state, &block, 101200
                    ).unwrap();

                    paths.push(path);
                }

                let mut selector = selector_r32le();

                assert!(selector.publish_disk_r32lec(
                    &paths, &publication, 101200
                ).unwrap());

                let mut first = selector_r32le();

                assert!(first.publish_disk_r32lec(
                    &paths[..1], &older, 101200
                ).unwrap());

                let reference =
                    TrustedRecoveryR32LEG1::capture(&selector);

                assert_eq!(reference.height, 2);
                assert!(reference.cumulative_work > 0);

                write_new_r32leg2a(
                    &reference_path,
                    &encode_reference_r32leg2a(&reference)
                );

                write_new_r32leg2a(
                    &root.join("writer.pid"),
                    std::process::id().to_string().as_bytes()
                );

                println!(
                    "G2A WRITER PID={} HEIGHT={} WORK={}",
                    std::process::id(),
                    reference.height,
                    reference.cumulative_work
                );

            } else if mode == "read" {
                let writer = std::fs::read_to_string(
                    root.join("writer.pid")
                ).unwrap().parse::<u32>().unwrap();

                assert_ne!(writer, std::process::id());

                let reference = decode_reference_r32leg2a(
                    &std::fs::read(&reference_path).unwrap()
                );

                let mut restored = selector_r32le();

                assert_eq!(
                    restored.recover_trusted_r32leg1(
                        &publication, &reference, 101200
                    ),
                    Ok(true)
                );

                assert_eq!(restored.active.money.height, 2);

                assert_eq!(
                    restored.active.money.issued,
                    100 * crate::money::UNIT
                );

                assert_eq!(
                    restored.active.money.ledger.active_count(),
                    2
                );

                assert_eq!(
                    restored.active.cumulative_work(),
                    reference.cumulative_work
                );

                reference.verify_exact(&restored).unwrap();

                let mut rollback = selector_r32le();
                let before = rollback.clone();

                assert!(rollback.recover_trusted_r32leg1(
                    &older, &reference, 101200
                ).is_err());

                assert_eq!(rollback, before);

                println!(
                    "G2A READER PID={} WRITER PID={} HEIGHT={} WORK={}",
                    std::process::id(),
                    writer,
                    reference.height,
                    reference.cumulative_work
                );

                println!("G2A ROLLBACK REJECTED");

                write_new_r32leg2a(
                    &root.join("reader.ok"),
                    b"RECOVERY AND ROLLBACK CHECKS OK"
                );
            } else {
                panic!("Invalid G2A mode");
            }
        }

        #[test]
        fn r32b5leg2a_real_process_restart() {
            let directory = TempStoreR32LD::new();
            let executable = std::env::current_exe().unwrap();

            for mode in ["write", "read"] {
                let output = std::process::Command::new(
                    &executable
                )
                .arg("r32b5leg2a_process_worker")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("NOVBIT_G2A_MODE", mode)
                .env("NOVBIT_G2A_ROOT", &directory.0)
                .output()
                .unwrap();

                println!(
                    "{}",
                    String::from_utf8_lossy(&output.stdout)
                );

                eprintln!(
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );

                assert!(output.status.success());
            }

            assert_eq!(
                std::fs::read(
                    directory.0.join("reader.ok")
                ).unwrap(),
                b"RECOVERY AND ROLLBACK CHECKS OK"
            );
        }


        fn crash_stage_r32leg2b2(stage: &str) {
            use std::process::{Command, Stdio};
            use std::time::{Duration, Instant};

            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let executable = std::env::current_exe().unwrap();

            let writer = Command::new(&executable)
                .arg("r32b5leg2a_process_worker")
                .arg("--test-threads=1")
                .env("NOVBIT_G2A_MODE", "write")
                .env("NOVBIT_G2A_ROOT", root)
                .status().unwrap();

            assert!(writer.success());

            let active = root.join("active.nvm");
            let original = std::fs::read(&active).unwrap();

            let reference_path = root.join("reference.test");
            let reference_bytes =
                std::fs::read(&reference_path).unwrap();

            let reference =
                decode_reference_r32leg2a(&reference_bytes);

            let marker = root.join("g2b2.ready");

            let mut child = Command::new(&executable)
                .arg("r32b5leg2b1_crash_worker")
                .arg("--test-threads=1")
                .env("NOVBIT_G2B1_ROOT", root)
                .env_remove("NOVBIT_G2B1_CRASH_MARKER")
                .env("NOVBIT_G2B2_STAGE", stage)
                .env("NOVBIT_G2B2_MARKER", &marker)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn().unwrap();

            let deadline =
                Instant::now() + Duration::from_secs(60);

            let mut ready = false;

            while Instant::now() < deadline {
                if marker.is_file() {
                    ready = true;
                    break;
                }

                if child.try_wait().unwrap().is_some() {
                    break;
                }

                std::thread::sleep(
                    Duration::from_millis(50)
                );
            }

            let pid = child.id();

            if child.try_wait().unwrap().is_none() {
                child.kill().unwrap();
            }

            let status = child.wait().unwrap();

            assert!(ready, "G2B2 hook not reached");
            assert!(!status.success());

            assert_eq!(
                std::fs::read_to_string(&marker)
                    .unwrap().parse::<u32>().unwrap(),
                pid
            );

            let pending =
                root.join("interrupted.nvm.pending");

            let published =
                root.join("interrupted.nvm");

            assert_eq!(
                std::fs::read(&pending).unwrap(),
                original
            );

            assert_eq!(
                std::fs::read(&active).unwrap(),
                original
            );

            assert_eq!(
                std::fs::read(&reference_path).unwrap(),
                reference_bytes
            );

            let publications =
                BranchSelectorR32I::discover_publications_r32lef(
                    root
                ).unwrap();

            if stage == "before" {
                assert!(!published.exists());
                assert_eq!(publications.len(), 2);
            } else {
                assert_eq!(
                    std::fs::read(&published).unwrap(),
                    original
                );

                assert_eq!(publications.len(), 3);

                let mut recovered = selector_r32le();

                assert_eq!(
                    recovered.recover_trusted_r32leg1(
                        &published, &reference, 101200
                    ),
                    Ok(true)
                );

                reference.verify_exact(&recovered).unwrap();

                assert_eq!(
                    recovered.active.money.issued,
                    100 * crate::money::UNIT
                );

                assert_eq!(
                    recovered.active.money.ledger.active_count(),
                    2
                );
            }

            let mut automatic = selector_r32le();

            assert_eq!(
                automatic.recover_directory_r32lef(
                    root, 101200
                ),
                Ok(true)
            );

            reference.verify_exact(&automatic).unwrap();

            let reader = Command::new(&executable)
                .arg("r32b5leg2a_process_worker")
                .arg("--test-threads=1")
                .env("NOVBIT_G2A_MODE", "read")
                .env("NOVBIT_G2A_ROOT", root)
                .status().unwrap();

            assert!(reader.success());

            assert_eq!(
                std::fs::read(root.join("reader.ok")).unwrap(),
                b"RECOVERY AND ROLLBACK CHECKS OK"
            );
        }

        #[test]
        fn r32b5leg2b2_stop_before_publication() {
            crash_stage_r32leg2b2("before");
        }

        #[test]
        fn r32b5leg2b2_stop_after_publication() {
            crash_stage_r32leg2b2("after");
        }

        #[test]
        fn r32b5leg2b3_transaction_worker() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{
                SpendContext, authorize_spend,
            };

            let mode = match std::env::var("NOVBIT_G2B3_MODE") {
                Ok(value) => value,
                Err(_) => return,
            };

            let root = std::path::PathBuf::from(
                std::env::var_os("NOVBIT_G2B3_ROOT").unwrap()
            );

            const UNIT: u64 = 100_000_000;
            const REWARD: u64 = 50 * UNIT;
            const NOW: u64 = 161200;

            let publication = root.join("active.nvm");
            let reference_path = root.join("reference.test");

            if mode == "write" {
                let (public, secret) = generate_keys().unwrap();
                let owner =
                    HybridOwner::from_public_key(&public).unwrap();

                let (recipient_public, _) = generate_keys().unwrap();
                let recipient =
                    HybridOwner::from_public_key(
                        &recipient_public
                    ).unwrap();

                let reward = payment_r32k(owner, REWARD);
                let fee_reward =
                    payment_r32k(owner, REWARD + UNIT);

                let mut state = parent_r32ld();
                let mut paths = Vec::new();

                let first = signed_block_r32k(
                    &state, 1, &[], &reward
                );

                let input = first.reward.as_ref().unwrap().0;

                for height in 1..=100u64 {
                    let block = signed_block_r32k(
                        &state, height, &[], &reward
                    );

                    let path = root.join(
                        format!("block-{}.nvb", height)
                    );

                    state = save_new_block_r32ld(
                        &path, &state, &block, NOW
                    ).unwrap();

                    paths.push(path);
                }

                assert_eq!(state.money.height, 100);
                assert!(state.money.ledger.contains(&input));

                assert!(state.money.maturity.verify_spend(
                    &input, 100
                ).is_err());

                assert!(state.money.maturity.verify_spend(
                    &input, 101
                ).is_ok());

                let intent = HybridIntent::new(
                    [90;32], [91;32],
                    vec![input],
                    vec![payment_r32k(
                        recipient, REWARD - UNIT
                    )],
                    UNIT
                ).unwrap();

                let context = SpendContext {
                    network: [90;32],
                    checkpoint: [91;32],
                    transaction: intent.intent_id().unwrap(),
                    input,
                    owner: owner.identity(),
                };

                let authorization = authorize_spend(
                    &context, &public, &secret
                ).unwrap();

                let tx = HybridSignedTransaction::new(
                    intent, vec![authorization]
                ).unwrap();

                let output =
                    tx.intent().output_records().unwrap()[0].id;

                let block = signed_block_r32k(
                    &state, 101,
                    std::slice::from_ref(&tx),
                    &fee_reward
                );

                let reward_id = block.reward.as_ref().unwrap().0;

                let path = root.join("block-101.nvb");

                state = save_new_block_r32ld(
                    &path, &state, &block, NOW
                ).unwrap();

                paths.push(path);

                assert_eq!(state.money.issued, 101 * REWARD);
                assert!(!state.money.ledger.contains(&input));
                assert!(state.money.ledger.contains(&output));

                let mut selector = selector_r32le();

                assert!(selector.publish_disk_r32lec(
                    &paths, &publication, NOW
                ).unwrap());

                assert_eq!(selector.active, state);

                let reference =
                    TrustedRecoveryR32LEG1::capture(&selector);

                write_new_r32leg2a(
                    &reference_path,
                    &encode_reference_r32leg2a(&reference)
                );

                write_new_r32leg2a(
                    &root.join("transaction.test"),
                    &tx.canonical_bytes().unwrap()
                );

                let mut ids = Vec::new();
                ids.extend_from_slice(&input);
                ids.extend_from_slice(&output);
                ids.extend_from_slice(&reward_id);

                write_new_r32leg2a(
                    &root.join("identities.test"), &ids
                );

                write_new_r32leg2a(
                    &root.join("writer.pid"),
                    std::process::id().to_string().as_bytes()
                );

                write_new_r32leg2a(
                    &root.join("transaction.ready"),
                    b"TRANSACTION PUBLISHED"
                );

                loop {
                    std::thread::sleep(
                        std::time::Duration::from_millis(100)
                    );
                }

            } else if mode == "read" {
                let writer = std::fs::read_to_string(
                    root.join("writer.pid")
                ).unwrap().parse::<u32>().unwrap();

                assert_ne!(writer, std::process::id());

                let reference = decode_reference_r32leg2a(
                    &std::fs::read(&reference_path).unwrap()
                );

                let mut restored = selector_r32le();

                assert_eq!(
                    restored.recover_trusted_r32leg1(
                        &publication, &reference, NOW
                    ),
                    Ok(true)
                );

                reference.verify_exact(&restored).unwrap();

                let ids = std::fs::read(
                    root.join("identities.test")
                ).unwrap();

                assert_eq!(ids.len(), 96);

                let input: Id = ids[0..32].try_into().unwrap();
                let output: Id = ids[32..64].try_into().unwrap();
                let reward_id: Id = ids[64..96].try_into().unwrap();

                let money = &restored.active.money;

                assert_eq!(money.height, 101);
                assert_eq!(money.issued, 101 * REWARD);
                assert_eq!(money.ledger.active_count(), 101);

                assert!(!money.ledger.contains(&input));
                assert!(money.ledger.known.contains(&input));
                assert!(money.ledger.contains(&output));
                assert!(money.ledger.contains(&reward_id));

                assert_eq!(
                    money.ledger.active.get(&output).unwrap().1,
                    PedersenGens::default().commit(
                        Scalar::from(REWARD - UNIT),
                        Scalar::from(42u64)
                    ).compress().to_bytes()
                );

                assert_eq!(
                    money.ledger.active.get(&reward_id).unwrap().1,
                    PedersenGens::default().commit(
                        Scalar::from(REWARD + UNIT),
                        Scalar::from(42u64)
                    ).compress().to_bytes()
                );

                assert!(money.maturity.verify_spend(
                    &reward_id, 200
                ).is_err());

                assert!(money.maturity.verify_spend(
                    &reward_id, 201
                ).is_ok());

                assert_eq!(
                    restored.active.cumulative_work(),
                    reference.cumulative_work
                );

                let tx = HybridSignedTransaction::decode_canonical_r32lb(
                    &std::fs::read(
                        root.join("transaction.test")
                    ).unwrap()
                ).unwrap();

                assert_eq!(tx.intent().inputs(), &[input]);
                assert_eq!(tx.intent().fee(), UNIT);

                let before = restored.active.clone();

                let owner = HybridOwner::from_identity(
                    [7;32]
                ).unwrap();

                let reward = payment_r32k(
                    owner, REWARD + UNIT
                );

                let block = signed_block_r32k(
                    &restored.active, 102,
                    std::slice::from_ref(&tx),
                    &reward
                );

                assert_eq!(
                    restored.active.apply(
                        block.parent,
                        block.height,
                        block.timestamp,
                        block.timestamp,
                        block.transactions,
                        block.reward,
                        block.nonce
                    ),
                    Err(MoneyError::InvalidAuthorization)
                );

                assert_eq!(restored.active, before);

                write_new_r32leg2a(
                    &root.join("transaction.ok"),
                    b"TRANSACTION RECOVERY AND REPLAY REJECTION OK"
                );

            } else {
                panic!("Invalid G2B3 mode");
            }
        }

        #[test]
        fn r32b5leg2b3_transaction_crash_recovery() {
            use std::process::Command;
            use std::time::{Duration, Instant};

            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let executable = std::env::current_exe().unwrap();

            let mut writer = Command::new(&executable)
                .arg("r32b5leg2b3_transaction_worker")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("NOVBIT_G2B3_MODE", "write")
                .env("NOVBIT_G2B3_ROOT", root)
                .spawn().unwrap();

            let deadline =
                Instant::now() + Duration::from_secs(600);

            let mut ready = false;

            while Instant::now() < deadline {
                if std::fs::read(
                    root.join("transaction.ready")
                ).ok().as_deref() == Some(
                    b"TRANSACTION PUBLISHED".as_slice()
                ) {
                    ready = true;
                    break;
                }

                if writer.try_wait().unwrap().is_some() {
                    break;
                }

                std::thread::sleep(
                    Duration::from_millis(100)
                );
            }

            let running = writer.try_wait().unwrap().is_none();

            if running {
                writer.kill().unwrap();
            }

            let status = writer.wait().unwrap();

            assert!(ready, "Transaction publication not reached");
            assert!(running, "Writer exited before forced stop");
            assert!(!status.success());

            let reader = Command::new(&executable)
                .arg("r32b5leg2b3_transaction_worker")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("NOVBIT_G2B3_MODE", "read")
                .env("NOVBIT_G2B3_ROOT", root)
                .status().unwrap();

            assert!(reader.success());

            assert_eq!(
                std::fs::read(
                    root.join("transaction.ok")
                ).unwrap(),
                b"TRANSACTION RECOVERY AND REPLAY REJECTION OK"
            );
        }

        #[test]
        fn r32b5leg2b4_transaction_worker() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{
                SpendContext, authorize_spend,
            };

            let mode = match std::env::var("NOVBIT_G2B4_MODE") {
                Ok(value) => value,
                Err(_) => return,
            };

            let root = std::path::PathBuf::from(
                std::env::var_os("NOVBIT_G2B4_ROOT").unwrap()
            );

            const UNIT: u64 = 100_000_000;
            const REWARD: u64 = 50 * UNIT;
            const NOW: u64 = 161200;

            let publication = root.join("active.nvm");
            let reference_path = root.join("reference.test");

            if mode == "write" {
                let (public, secret) = generate_keys().unwrap();
                let owner =
                    HybridOwner::from_public_key(&public).unwrap();

                let (recipient_public, _) = generate_keys().unwrap();
                let recipient =
                    HybridOwner::from_public_key(
                        &recipient_public
                    ).unwrap();

                let reward = payment_r32k(owner, REWARD);
                let fee_reward =
                    payment_r32k(owner, REWARD);

                let mut state = parent_r32ld();
                let mut paths = Vec::new();

                let first = signed_block_r32k(
                    &state, 1, &[], &reward
                );

                let input = first.reward.as_ref().unwrap().0;

                for height in 1..=100u64 {
                    let block = signed_block_r32k(
                        &state, height, &[], &reward
                    );

                    let path = root.join(
                        format!("block-{}.nvb", height)
                    );

                    state = save_new_block_r32ld(
                        &path, &state, &block, NOW
                    ).unwrap();

                    paths.push(path);
                }

                assert_eq!(state.money.height, 100);
                assert!(state.money.ledger.contains(&input));

                assert!(state.money.maturity.verify_spend(
                    &input, 100
                ).is_err());

                assert!(state.money.maturity.verify_spend(
                    &input, 101
                ).is_ok());

                let intent = HybridIntent::new(
                    [90;32], [91;32],
                    vec![input],
                    vec![payment_r32k(
                        recipient, REWARD
                    )],
                    0u64
                ).unwrap();

                let context = SpendContext {
                    network: [90;32],
                    checkpoint: [91;32],
                    transaction: intent.intent_id().unwrap(),
                    input,
                    owner: owner.identity(),
                };

                let authorization = authorize_spend(
                    &context, &public, &secret
                ).unwrap();

                let tx = HybridSignedTransaction::new(
                    intent, vec![authorization]
                ).unwrap();

                // Independent conflicting transaction, also zero fee.
                let conflicting_intent = HybridIntent::new(
                    [90;32], [91;32],
                    vec![input],
                    vec![payment_r32k(owner, REWARD)],
                    0
                ).unwrap();

                let conflicting_context = SpendContext {
                    network: [90;32],
                    checkpoint: [91;32],
                    transaction: conflicting_intent.intent_id().unwrap(),
                    input,
                    owner: owner.identity(),
                };

                let conflicting_auth = authorize_spend(
                    &conflicting_context, &public, &secret
                ).unwrap();

                let conflicting_tx = HybridSignedTransaction::new(
                    conflicting_intent, vec![conflicting_auth]
                ).unwrap();

                assert_ne!(
                    tx.intent().intent_id().unwrap(),
                    conflicting_tx.intent().intent_id().unwrap()
                );

                // Prove the alternative is valid before the first spend.
                let mut alternative = state.clone();

                let alternative_block = signed_block_r32k(
                    &alternative, 101,
                    std::slice::from_ref(&conflicting_tx),
                    &reward
                );

                alternative.apply(
                    alternative_block.parent,
                    alternative_block.height,
                    alternative_block.timestamp,
                    alternative_block.timestamp,
                    alternative_block.transactions,
                    alternative_block.reward,
                    alternative_block.nonce
                ).unwrap();

                assert_eq!(alternative.money.issued, 101 * REWARD);

                write_new_r32leg2a(
                    &root.join("conflicting.test"),
                    &conflicting_tx.canonical_bytes().unwrap()
                );

                let output =
                    tx.intent().output_records().unwrap()[0].id;

                let block = signed_block_r32k(
                    &state, 101,
                    std::slice::from_ref(&tx),
                    &fee_reward
                );

                let reward_id = block.reward.as_ref().unwrap().0;

                let path = root.join("block-101.nvb");

                state = save_new_block_r32ld(
                    &path, &state, &block, NOW
                ).unwrap();

                paths.push(path);

                assert_eq!(state.money.issued, 101 * REWARD);
                assert!(!state.money.ledger.contains(&input));
                assert!(state.money.ledger.contains(&output));

                let mut selector = selector_r32le();

                assert!(selector.publish_disk_r32lec(
                    &paths, &publication, NOW
                ).unwrap());

                assert_eq!(selector.active, state);

                let reference =
                    TrustedRecoveryR32LEG1::capture(&selector);

                write_new_r32leg2a(
                    &reference_path,
                    &encode_reference_r32leg2a(&reference)
                );

                write_new_r32leg2a(
                    &root.join("transaction.test"),
                    &tx.canonical_bytes().unwrap()
                );

                let mut ids = Vec::new();
                ids.extend_from_slice(&input);
                ids.extend_from_slice(&output);
                ids.extend_from_slice(&reward_id);

                write_new_r32leg2a(
                    &root.join("identities.test"), &ids
                );

                write_new_r32leg2a(
                    &root.join("writer.pid"),
                    std::process::id().to_string().as_bytes()
                );

                write_new_r32leg2a(
                    &root.join("transaction.ready"),
                    b"TRANSACTION PUBLISHED"
                );

                loop {
                    std::thread::sleep(
                        std::time::Duration::from_millis(100)
                    );
                }

            } else if mode == "read" {
                let writer = std::fs::read_to_string(
                    root.join("writer.pid")
                ).unwrap().parse::<u32>().unwrap();

                assert_ne!(writer, std::process::id());

                let reference = decode_reference_r32leg2a(
                    &std::fs::read(&reference_path).unwrap()
                );

                let mut restored = selector_r32le();

                assert_eq!(
                    restored.recover_trusted_r32leg1(
                        &publication, &reference, NOW
                    ),
                    Ok(true)
                );

                reference.verify_exact(&restored).unwrap();

                let ids = std::fs::read(
                    root.join("identities.test")
                ).unwrap();

                assert_eq!(ids.len(), 96);

                let input: Id = ids[0..32].try_into().unwrap();
                let output: Id = ids[32..64].try_into().unwrap();
                let reward_id: Id = ids[64..96].try_into().unwrap();

                let money = &restored.active.money;

                assert_eq!(money.height, 101);
                assert_eq!(money.issued, 101 * REWARD);
                assert_eq!(money.ledger.active_count(), 101);

                assert!(!money.ledger.contains(&input));
                assert!(money.ledger.known.contains(&input));
                assert!(money.ledger.contains(&output));
                assert!(money.ledger.contains(&reward_id));

                assert_eq!(
                    money.ledger.active.get(&output).unwrap().1,
                    PedersenGens::default().commit(
                        Scalar::from(REWARD),
                        Scalar::from(42u64)
                    ).compress().to_bytes()
                );

                assert_eq!(
                    money.ledger.active.get(&reward_id).unwrap().1,
                    PedersenGens::default().commit(
                        Scalar::from(REWARD),
                        Scalar::from(42u64)
                    ).compress().to_bytes()
                );

                assert!(money.maturity.verify_spend(
                    &reward_id, 200
                ).is_err());

                assert!(money.maturity.verify_spend(
                    &reward_id, 201
                ).is_ok());

                assert_eq!(
                    restored.active.cumulative_work(),
                    reference.cumulative_work
                );

                let tx = HybridSignedTransaction::decode_canonical_r32lb(
                    &std::fs::read(
                        root.join("transaction.test")
                    ).unwrap()
                ).unwrap();

                assert_eq!(tx.intent().inputs(), &[input]);
                assert_eq!(tx.intent().fee(), 0);

                let before = restored.active.clone();

                let owner = HybridOwner::from_identity(
                    [7;32]
                ).unwrap();

                let reward = payment_r32k(
                    owner, REWARD
                );

                let block = signed_block_r32k(
                    &restored.active, 102,
                    std::slice::from_ref(&tx),
                    &reward
                );

                assert_eq!(
                    restored.active.apply(
                        block.parent,
                        block.height,
                        block.timestamp,
                        block.timestamp,
                        block.transactions,
                        block.reward,
                        block.nonce
                    ),
                    Err(MoneyError::InvalidAuthorization)
                );

                assert_eq!(restored.active, before);

                // Reject a distinct, previously valid double spend.
                let conflicting = HybridSignedTransaction::decode_canonical_r32lb(
                    &std::fs::read(
                        root.join("conflicting.test")
                    ).unwrap()
                ).unwrap();

                assert_eq!(conflicting.intent().fee(), 0);
                assert_eq!(conflicting.intent().inputs(), &[input]);

                assert_ne!(
                    conflicting.intent().intent_id().unwrap(),
                    tx.intent().intent_id().unwrap()
                );

                let conflicting_block = signed_block_r32k(
                    &restored.active, 102,
                    std::slice::from_ref(&conflicting),
                    &reward
                );

                assert_eq!(
                    restored.active.apply(
                        conflicting_block.parent,
                        conflicting_block.height,
                        conflicting_block.timestamp,
                        conflicting_block.timestamp,
                        conflicting_block.transactions,
                        conflicting_block.reward,
                        conflicting_block.nonce
                    ),
                    Err(MoneyError::InvalidAuthorization)
                );

                assert_eq!(restored.active, before);


                write_new_r32leg2a(
                    &root.join("transaction.ok"),
                    b"TRANSACTION RECOVERY AND REPLAY REJECTION OK"
                );

            } else {
                panic!("Invalid G2B4 mode");
            }
        }

        #[test]
        fn r32b5leg2b4_transaction_crash_recovery() {
            use std::process::Command;
            use std::time::{Duration, Instant};

            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let executable = std::env::current_exe().unwrap();

            let mut writer = Command::new(&executable)
                .arg("r32b5leg2b4_transaction_worker")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("NOVBIT_G2B4_MODE", "write")
                .env("NOVBIT_G2B4_ROOT", root)
                .spawn().unwrap();

            let deadline =
                Instant::now() + Duration::from_secs(600);

            let mut ready = false;

            while Instant::now() < deadline {
                if std::fs::read(
                    root.join("transaction.ready")
                ).ok().as_deref() == Some(
                    b"TRANSACTION PUBLISHED".as_slice()
                ) {
                    ready = true;
                    break;
                }

                if writer.try_wait().unwrap().is_some() {
                    break;
                }

                std::thread::sleep(
                    Duration::from_millis(100)
                );
            }

            let running = writer.try_wait().unwrap().is_none();

            if running {
                writer.kill().unwrap();
            }

            let status = writer.wait().unwrap();

            assert!(ready, "Transaction publication not reached");
            assert!(running, "Writer exited before forced stop");
            assert!(!status.success());

            let reader = Command::new(&executable)
                .arg("r32b5leg2b4_transaction_worker")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("NOVBIT_G2B4_MODE", "read")
                .env("NOVBIT_G2B4_ROOT", root)
                .status().unwrap();

            assert!(reader.success());

            assert_eq!(
                std::fs::read(
                    root.join("transaction.ok")
                ).unwrap(),
                b"TRANSACTION RECOVERY AND REPLAY REJECTION OK"
            );
        }


        #[test]
        fn r32b5leg2b1_crash_worker() {
            let root = match std::env::var_os(
                "NOVBIT_G2B1_ROOT"
            ) {
                Some(value) => std::path::PathBuf::from(value),
                None => return,
            };

            let mut selector = selector_r32le();

            let paths = vec![
                root.join("block-1.nvb"),
                root.join("block-2.nvb"),
            ];

            selector.publish_disk_r32lec(
                &paths,
                &root.join("interrupted.nvm"),
                101200
            ).unwrap();

            panic!("Crash hook was not reached");
        }

        #[test]
        fn r32b5leg2b1_forced_process_stop() {
            use std::process::{Command, Stdio};
            use std::time::{Duration, Instant};

            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let executable = std::env::current_exe().unwrap();

            let writer = Command::new(&executable)
                .arg("r32b5leg2a_process_worker")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("NOVBIT_G2A_MODE", "write")
                .env("NOVBIT_G2A_ROOT", root)
                .status()
                .unwrap();

            assert!(writer.success());

            let active = root.join("active.nvm");
            let reference = root.join("reference.test");

            let original = std::fs::read(&active).unwrap();
            let original_reference =
                std::fs::read(&reference).unwrap();

            let marker = root.join("crash.ready");

            let mut child = Command::new(&executable)
                .arg("r32b5leg2b1_crash_worker")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("NOVBIT_G2B1_ROOT", root)
                .env("NOVBIT_G2B1_CRASH_MARKER", &marker)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();

            let deadline =
                Instant::now() + Duration::from_secs(60);

            let mut ready = false;

            while Instant::now() < deadline {
                if marker.is_file() {
                    ready = true;
                    break;
                }

                if child.try_wait().unwrap().is_some() {
                    break;
                }

                std::thread::sleep(
                    Duration::from_millis(50)
                );
            }

            let pid = child.id();

            if child.try_wait().unwrap().is_none() {
                child.kill().unwrap();
            }

            let status = child.wait().unwrap();

            assert!(ready, "Crash hook not reached");
            assert!(!status.success());

            assert_eq!(
                std::fs::read_to_string(&marker)
                    .unwrap()
                    .parse::<u32>()
                    .unwrap(),
                pid
            );

            let pending =
                root.join("interrupted.nvm.pending");

            assert!(pending.is_file());

            let partial = std::fs::read(&pending).unwrap();

            assert!(!partial.is_empty());
            assert!(partial.len() < original.len());

            assert!(
                !root.join("interrupted.nvm").exists()
            );

            assert_eq!(
                std::fs::read(&active).unwrap(),
                original
            );

            assert_eq!(
                std::fs::read(&reference).unwrap(),
                original_reference
            );

            let publications =
                BranchSelectorR32I::discover_publications_r32lef(
                    root
                ).unwrap();

            assert_eq!(publications.len(), 2);

            assert!(publications.iter().all(|path| {
                path.extension() ==
                    Some(std::ffi::OsStr::new("nvm"))
            }));

            let reader = Command::new(&executable)
                .arg("r32b5leg2a_process_worker")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("NOVBIT_G2A_MODE", "read")
                .env("NOVBIT_G2A_ROOT", root)
                .status()
                .unwrap();

            assert!(reader.success());

            assert_eq!(
                std::fs::read(root.join("reader.ok"))
                    .unwrap(),
                b"RECOVERY AND ROLLBACK CHECKS OK"
            );

            println!(
                "G2B1 FORCED STOP PID={} RECOVERY OK",
                pid
            );
        }

        #[test]
        fn r32b5leg1_exact_recovery() {
            let (_dir, _, publication, original) =
                fixture_r32led();

            let reference =
                TrustedRecoveryR32LEG1::capture(&original);

            let mut restored = selector_r32le();

            assert_eq!(restored.recover_trusted_r32leg1(
                &publication, &reference, 101200
            ), Ok(true));

            assert_eq!(restored, original);
        }

        #[test]
        fn r32b5leg1_wrong_network_atomic() {
            let (_dir, _, publication, original) =
                fixture_r32led();

            let mut reference =
                TrustedRecoveryR32LEG1::capture(&original);

            reference.network = [99; 32];

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_trusted_r32leg1(
                &publication, &reference, 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        #[test]
        fn r32b5leg1_wrong_checkpoint() {
            let (_dir, _, _, original) =
                fixture_r32led();

            let mut reference =
                TrustedRecoveryR32LEG1::capture(&original);

            reference.checkpoint = [99; 32];

            assert!(reference.verify_exact(&original).is_err());
        }

        #[test]
        fn r32b5leg1_wrong_anchor() {
            let (_dir, _, _, original) =
                fixture_r32led();

            let mut reference =
                TrustedRecoveryR32LEG1::capture(&original);

            reference.anchor = [99; 32];

            assert!(reference.verify_exact(&original).is_err());
        }

        #[test]
        fn r32b5leg1_wrong_height() {
            let (_dir, _, _, original) =
                fixture_r32led();

            let mut reference =
                TrustedRecoveryR32LEG1::capture(&original);

            reference.height += 1;

            assert!(reference.verify_exact(&original).is_err());
        }

        #[test]
        fn r32b5leg1_wrong_work_tip() {
            let (_dir, _, _, original) =
                fixture_r32led();

            let mut reference =
                TrustedRecoveryR32LEG1::capture(&original);

            reference.work_tip[0] ^= 1;

            assert!(reference.verify_exact(&original).is_err());
        }

        #[test]
        fn r32b5leg1_wrong_cumulative_work() {
            let (_dir, _, _, original) =
                fixture_r32led();

            let mut reference =
                TrustedRecoveryR32LEG1::capture(&original);

            reference.cumulative_work += 1;

            assert!(reference.verify_exact(&original).is_err());
        }

        #[test]
        fn r32b5leg1_old_publication_after_reset() {
            let (directory, paths, _, original) =
                fixture_r32led();

            let reference =
                TrustedRecoveryR32LEG1::capture(&original);

            let older = directory.0.join("older-leg1.nvm");
            let mut first = selector_r32le();

            assert!(first.publish_disk_r32lec(
                &paths[..1], &older, 101200
            ).unwrap());

            let mut restored = selector_r32le();
            let before = restored.clone();

            assert!(restored.recover_trusted_r32leg1(
                &older, &reference, 101200
            ).is_err());

            assert_eq!(restored, before);
        }

        // R32B5LEG2B5: two independent zero-fee spends in one block.
        // Test-only fixture, no real wallet, keys, or production funds.
        #[test]
        fn r32b5leg2b5_multi_worker() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{
                SpendContext, authorize_spend,
            };

            let mode = match std::env::var("NOVBIT_G2B5_MODE") {
                Ok(value) => value,
                Err(_) => return,
            };
            let root = std::path::PathBuf::from(
                std::env::var_os("NOVBIT_G2B5_ROOT").unwrap()
            );
            const REWARD: u64 = 50 * 100_000_000;
            const NOW: u64 = 100000 + 103 * 600;
            let publication = root.join("active.nvm");
            let reference_path = root.join("reference.test");

            if mode == "write" {
                let (public, secret) = generate_keys().unwrap();
                let owner = HybridOwner::from_public_key(&public).unwrap();
                let (public_a, _) = generate_keys().unwrap();
                let (public_b, _) = generate_keys().unwrap();
                let recipient_a = HybridOwner::from_public_key(&public_a).unwrap();
                let recipient_b = HybridOwner::from_public_key(&public_b).unwrap();
                assert_ne!(recipient_a, recipient_b);
                assert_ne!(owner, recipient_a);
                let reward = payment_r32k(owner, REWARD);

                let mut state = parent_r32ld();
                let mut paths = Vec::new();
                let mut inputs = Vec::new();

                for height in 1..=101u64 {
                    let block = signed_block_r32k(&state, height, &[], &reward);
                    if height <= 2 {
                        inputs.push(block.reward.as_ref().unwrap().0);
                    }
                    let path = root.join(format!("block-{}.nvb", height));
                    state = save_new_block_r32ld(&path, &state, &block, NOW).unwrap();
                    paths.push(path);
                }

                assert_eq!(state.money.height, 101);
                assert_eq!(state.money.issued, 101 * REWARD);
                assert_eq!(state.money.ledger.active_count(), 101);
                assert_ne!(inputs[0], inputs[1]);
                for input in &inputs {
                    assert!(state.money.ledger.contains(input));
                    assert!(state.money.maturity.verify_spend(input, 102).is_ok());
                }
                assert!(state.money.maturity.verify_spend(&inputs[1], 101).is_err());

                let make = |input: Id, recipient: HybridOwner| {
                    let intent = HybridIntent::new(
                        [90;32], [91;32], vec![input],
                        vec![payment_r32k(recipient, REWARD)], 0
                    ).unwrap();
                    let context = SpendContext {
                        network: [90;32], checkpoint: [91;32],
                        transaction: intent.intent_id().unwrap(),
                        input, owner: owner.identity(),
                    };
                    let auth = authorize_spend(&context, &public, &secret).unwrap();
                    HybridSignedTransaction::new(intent, vec![auth]).unwrap()
                };

                // The third signed transaction spends input 1 in a different way.
                let txs = [
                    make(inputs[0], recipient_a),
                    make(inputs[1], recipient_b),
                    make(inputs[0], owner),
                ];
                assert_ne!(txs[0].intent().intent_id().unwrap(),
                           txs[2].intent().intent_id().unwrap());
                for tx in &txs {
                    assert_eq!(tx.intent().fee(), 0);
                    // Each transaction, including the conflict, is valid alone.
                    let mut trial = state.clone();
                    let block = signed_block_r32k(
                        &trial, 102, std::slice::from_ref(tx), &reward
                    );
                    trial.apply(block.parent, block.height, block.timestamp, NOW,
                                block.transactions, block.reward, block.nonce).unwrap();
                    assert_eq!(trial.money.issued, 102 * REWARD);
                }

                let before = state.clone();
                let mut trial = state.clone();
                let bad = signed_block_r32k(&trial, 102, &txs, &reward);
                assert_eq!(
                    trial.apply(bad.parent, bad.height, bad.timestamp, NOW,
                                bad.transactions, bad.reward, bad.nonce),
                    Err(MoneyError::InvalidAuthorization)
                );
                assert_eq!(trial, before, "Whole block must roll back");
                let rejected = root.join("rejected.nvb");
                assert!(matches!(
                    save_new_block_r32ld(&rejected, &state, &bad, NOW),
                    Err(StoreErrorR32LD::Consensus)
                ));
                assert!(!rejected.exists(), "Rejected block must not be published");
                assert_eq!(state, before);
                let malformed_history = root.join("invalid-candidate.test");
                write_new_r32leg2a(&malformed_history, &pack_r32ld(&bad).unwrap());
                assert!(matches!(
                    load_block_r32ld(&malformed_history, &state, NOW),
                    Err(StoreErrorR32LD::Consensus)
                ));

                let good = signed_block_r32k(&state, 102, &txs[..2], &reward);
                let reward_id = good.reward.as_ref().unwrap().0;
                let path = root.join("block-102.nvb");
                let saved = save_new_block_r32ld(&path, &state, &good, NOW).unwrap();
                let (decoded, loaded) = load_block_r32ld(&path, &state, NOW).unwrap();
                assert_eq!(saved, loaded);
                assert_eq!(decoded.transactions.len(), 2);
                for (actual, expected) in decoded.transactions.iter().zip(&txs[..2]) {
                    assert_eq!(actual.canonical_bytes().unwrap(), expected.canonical_bytes().unwrap());
                }
                paths.push(path);
                assert_eq!(saved.money.height, 102);
                assert_eq!(saved.money.issued, 102 * REWARD);
                assert_eq!(saved.money.ledger.active_count(), 102);

                let mut ids = Vec::new();
                ids.extend_from_slice(&inputs[0]);
                ids.extend_from_slice(&inputs[1]);
                for tx in &txs[..2] {
                    let record = tx.intent().output_records().unwrap()[0].id;
                    assert!(saved.money.ledger.contains(&record));
                    ids.extend_from_slice(&record);
                }
                ids.extend_from_slice(&reward_id);
                for input in &inputs {
                    assert!(!saved.money.ledger.contains(input));
                    assert!(saved.money.ledger.known.contains(input));
                }

                let mut selector = selector_r32le();
                assert!(selector.publish_disk_r32lec(&paths, &publication, NOW).unwrap());
                assert_eq!(selector.active, saved);
                let reference = TrustedRecoveryR32LEG1::capture(&selector);
                write_new_r32leg2a(&reference_path, &encode_reference_r32leg2a(&reference));
                for (i, tx) in txs.iter().enumerate() {
                    write_new_r32leg2a(&root.join(format!("tx-{}.test", i)),
                                       &tx.canonical_bytes().unwrap());
                }
                write_new_r32leg2a(&root.join("identities.test"), &ids);
                write_new_r32leg2a(&root.join("writer.pid"),
                                   std::process::id().to_string().as_bytes());
                write_new_r32leg2a(&root.join("multi.ready"), b"G2B5 PUBLISHED");
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            } else if mode == "read" {
                let writer = std::fs::read_to_string(root.join("writer.pid"))
                    .unwrap().parse::<u32>().unwrap();
                assert_ne!(writer, std::process::id());
                let reference = decode_reference_r32leg2a(&std::fs::read(&reference_path).unwrap());
                let mut restored = selector_r32le();
                assert_eq!(restored.recover_trusted_r32leg1(&publication, &reference, NOW),
                           Ok(true));
                reference.verify_exact(&restored).unwrap();
                let raw = std::fs::read(root.join("identities.test")).unwrap();
                assert_eq!(raw.len(), 160);
                let ids: Vec<Id> = raw.chunks_exact(32)
                    .map(|part| part.try_into().unwrap()).collect();
                let money = &restored.active.money;
                assert_eq!(money.height, 102);
                assert_eq!(money.issued, 102 * REWARD);
                assert_eq!(money.ledger.active_count(), 102);
                assert_eq!(restored.active.cumulative_work(), reference.cumulative_work);
                for input in &ids[..2] {
                    assert!(!money.ledger.contains(input));
                    assert!(money.ledger.known.contains(input));
                }
                let commitment = PedersenGens::default().commit(
                    Scalar::from(REWARD), Scalar::from(42u64)
                ).compress().to_bytes();
                for output in &ids[2..] {
                    assert!(money.ledger.contains(output));
                    assert_eq!(money.ledger.active.get(output).unwrap().1, commitment);
                }
                assert!(money.maturity.verify_spend(&ids[4], 201).is_err());
                assert!(money.maturity.verify_spend(&ids[4], 202).is_ok());
                let mut txs = Vec::new();
                for i in 0..3 {
                    txs.push(HybridSignedTransaction::decode_canonical_r32lb(
                        &std::fs::read(root.join(format!("tx-{}.test", i))).unwrap()
                    ).unwrap());
                }
                assert_ne!(txs[0].intent().intent_id().unwrap(),
                           txs[2].intent().intent_id().unwrap());
                for i in 0..2 {
                    assert_eq!(txs[i].intent().output_records().unwrap()[0].id, ids[i+2]);
                    let descriptor = txs[i].intent().outputs()[0].descriptor();
                    assert_eq!(money.ledger.active.get(&ids[i+2]).unwrap().0, descriptor.owner());
                }
                let before = restored.active.clone();
                let reward = payment_r32k(HybridOwner::from_identity([7;32]).unwrap(), REWARD);
                for (i, tx) in txs.iter().enumerate() {
                    assert_eq!(tx.intent().fee(), 0);
                    assert_eq!(tx.intent().inputs(), &[ids[i % 2]]);
                    let replay = signed_block_r32k(
                        &restored.active, 103, std::slice::from_ref(tx), &reward
                    );
                    assert_eq!(
                        restored.active.apply(replay.parent, replay.height, replay.timestamp, NOW,
                                              replay.transactions, replay.reward, replay.nonce),
                        Err(MoneyError::InvalidAuthorization)
                    );
                    assert_eq!(restored.active, before);
                }
                write_new_r32leg2a(&root.join("multi.ok"), b"G2B5 RECOVERY OK");
                println!("G2B5: 2 ZERO-FEE TX; 3 REPLAYS REJECTED; SUPPLY 5100 NOVBIT (TEST)");
            } else {
                panic!("Invalid G2B5 mode");
            }
        }

        #[test]
        fn r32b5leg2b5_multi_crash_recovery() {
            use std::process::Command;
            use std::time::{Duration, Instant};
            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let executable = std::env::current_exe().unwrap();
            let launch = |mode: &str| {
                Command::new(&executable)
                    .arg("r32b5leg2b5_multi_worker")
                    .arg("--nocapture")
                    .arg("--test-threads=1")
                    .env("NOVBIT_G2B5_MODE", mode)
                    .env("NOVBIT_G2B5_ROOT", root)
                    .spawn().unwrap()
            };
            let mut writer = launch("write");
            let deadline = Instant::now() + Duration::from_secs(1200);
            let mut ready = false;
            while Instant::now() < deadline {
                if std::fs::read(root.join("multi.ready")).ok().as_deref()
                    == Some(b"G2B5 PUBLISHED".as_slice()) {
                    ready = true;
                    break;
                }
                if writer.try_wait().unwrap().is_some() { break; }
                std::thread::sleep(Duration::from_millis(100));
            }
            let running = writer.try_wait().unwrap().is_none();
            if running { writer.kill().unwrap(); }
            let status = writer.wait().unwrap();
            assert!(ready && running && !status.success(), "Writer failed before forced stop");

            let mut reader = launch("read");
            let deadline = Instant::now() + Duration::from_secs(1200);
            let status = loop {
                if let Some(status) = reader.try_wait().unwrap() { break status; }
                if Instant::now() >= deadline {
                    reader.kill().unwrap();
                    reader.wait().unwrap();
                    panic!("Reader timeout");
                }
                std::thread::sleep(Duration::from_millis(100));
            };
            assert!(status.success());
            assert_eq!(std::fs::read(root.join("multi.ok")).unwrap(), b"G2B5 RECOVERY OK");
        }

        #[test]
        fn r32b5leg2b6_block_capacity() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 165;
            const NOW: u64 = 100000 + HEIGHT * 600;

            let setup = Instant::now();
            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public, _) = generate_keys().unwrap();
            let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner, recipient);
            let reward = payment_r32k(owner, REWARD);
            let mut state = parent_r32ld();
            let mut inputs = Vec::new();

            for height in 1..HEIGHT {
                let b = signed_block_r32k(&state, height, &[], &reward);
                if height <= 65 {
                    inputs.push(b.reward.as_ref().unwrap().0);
                }
                state.apply(b.parent, b.height, b.timestamp, NOW,
                            b.transactions, b.reward, b.nonce).unwrap();
            }

            assert_eq!(state.money.height, HEIGHT - 1);
            assert_eq!(state.money.issued, (HEIGHT - 1) * REWARD);
            assert_eq!(state.money.ledger.active_count(), 164);
            assert_eq!(inputs.len(), 65);

            let mut txs = Vec::new();
            for &input in &inputs {
                assert!(state.money.ledger.contains(&input));
                assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                let intent = HybridIntent::new(
                    [90;32], [91;32], vec![input],
                    vec![payment_r32k(recipient, REWARD)], 0
                ).unwrap();
                let context = SpendContext {
                    network: [90;32], checkpoint: [91;32],
                    transaction: intent.intent_id().unwrap(),
                    input, owner: owner.identity(),
                };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                txs.push(HybridSignedTransaction::new(intent, vec![auth]).unwrap());
            }

            println!("G2B6_SETUP_MS={}", setup.elapsed().as_millis());
            let baseline = state.clone();
            for n in [1usize, 8, 16, 32, 64] {
                let block = signed_block_r32k(&state, HEIGHT, &txs[..n], &reward);
                let start = Instant::now();
                let bytes = encode_block_r32lc(&block).unwrap();
                let encode_us = start.elapsed().as_micros();
                let start = Instant::now();
                let decoded = OwnedBlockR32LC::decode(&bytes).unwrap();
                let decode_us = start.elapsed().as_micros();
                assert_eq!(decoded.transactions.len(), n);

                let mut samples = [0u128;3];
                for sample in &mut samples {
                    let mut trial = state.clone();
                    let b = decoded.borrowed();
                    let start = Instant::now();
                    trial.apply(b.parent, b.height, b.timestamp, NOW,
                                b.transactions, b.reward, b.nonce).unwrap();
                    *sample = start.elapsed().as_micros();
                    assert_eq!(trial.money.height, HEIGHT);
                    assert_eq!(trial.money.issued, HEIGHT * REWARD);
                    assert_eq!(trial.money.ledger.active_count(), 165);
                    for (i, input) in inputs.iter().enumerate() {
                        assert_eq!(trial.money.ledger.contains(input), i >= n);
                    }
                    for tx in &txs[..n] {
                        assert_eq!(tx.intent().fee(), 0);
                        let id = tx.intent().output_records().unwrap()[0].id;
                        assert!(trial.money.ledger.contains(&id));
                    }
                }
                samples.sort();
                println!(
                    "G2B6|TX={}|BYTES={}|ENCODE_US={}|DECODE_US={}|VALIDATE_MIN_US={}|VALIDATE_MEDIAN_US={}|VALIDATE_MAX_US={}",
                    n, bytes.len(), encode_us, decode_us,
                    samples[0], samples[1], samples[2]
                );
                if n == 64 {
                    let dir = TempStoreR32LD::new();
                    let path = dir.0.join("block64.nvb");
                    let start = Instant::now();
                    let saved = save_new_block_r32ld(&path, &state, &block, NOW).unwrap();
                    let save_us = start.elapsed().as_micros();
                    let start = Instant::now();
                    let (restored, loaded) = load_block_r32ld(&path, &state, NOW).unwrap();
                    let load_us = start.elapsed().as_micros();
                    assert_eq!(restored.transactions.len(), 64);
                    assert_eq!(saved, loaded);
                    println!("G2B6_DISK|BYTES={}|SAVE_US={}|LOAD_US={}",
                             std::fs::metadata(&path).unwrap().len(), save_us, load_us);
                }
                assert_eq!(state, baseline);
            }
            let over = signed_block_r32k(&state, HEIGHT, &txs, &reward);
            assert!(encode_block_r32lc(&over).is_err());
            assert_eq!(state, baseline);
            println!("G2B6_LIMIT_65_REJECTED");
        }

        // G2B8 experimental V2 capacity, confined to cfg(test).
        // Copies of the verified V1 paths, differing only in count cap and codec domain.
        const MAX_TX_G2B8: usize = 1000;
        const MAGIC_G2B8: &[u8] = b"NOVBIT/HYBRID/BLOCK/R32LC/V2";
        const NET_G2B8: Id = [94;32];
        const CHECK_G2B8: Id = [95;32];

        impl HybridSettlementR32 {
            fn settle_g2b8(
                &mut self,
                parent: Id,
                height: u64,
                transactions: &[HybridSignedTransaction],
                reward_output: Option<(Id, &HybridPaymentOutput, Scalar)>,
            ) -> Result<(), MoneyError> {

                self.continuity.verify_parent(parent, height)?;
                if self.continuity.height != self.height {
                    return Err(MoneyError::InvalidContext);
                }

                let next_height = self.height
                    .checked_add(1)
                    .ok_or(MoneyError::InvalidContext)?;

                if height != next_height {
                    return Err(MoneyError::InvalidContext);
                }

                if transactions.len() > MAX_TX_G2B8 {
                    return Err(MoneyError::InvalidContext);
                }

                if self.issued != crate::money::supply_at(self.height) {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut candidate = self.clone();
                let mut fees = 0u64;

                for tx in transactions {
                    for id in tx.intent().inputs() {
                        candidate.maturity.verify_spend(id, height)?;
                    }

                    candidate.ledger.apply(tx)?;

                    fees = fees.checked_add(tx.intent().fee())
                        .ok_or(MoneyError::InvalidFee)?;

                    if fees > self.issued {
                        return Err(MoneyError::InvalidFee);
                    }

                    for id in tx.intent().inputs() {
                        candidate.maturity.consume(id, height)?;
                    }
                }

                let allowed = crate::money::allowed_coinbase(
                    height, fees
                ).map_err(|_| MoneyError::InvalidContext)?;

                match reward_output {
                    Some((id, output, blind)) => {
                        if id == [0; 32] || allowed == 0 {
                            return Err(MoneyError::InvalidOutput);
                        }

                        if candidate.ledger.known.contains(&id) {
                            return Err(MoneyError::KnownOutput);
                        }

                        verify_hybrid_proofs(output)?;

                        let descriptor = output.descriptor();

                        verify_reward_id_r32(
                            id,
                            self.ledger.network,
                            parent,
                            height,
                            &descriptor,
                        )?;

                        verify_reward_commitment_r32(
                            height,
                            fees,
                            descriptor.commitment(),
                            blind,
                        )?;

                        candidate.maturity.register(id, height)?;

                        candidate.ledger.known.insert(id);

                        candidate.ledger.active.insert(
                            id,
                            (
                                descriptor.owner(),
                                descriptor.commitment(),
                            ),
                        );
                    }

                    None => {
                        if allowed != 0 {
                            return Err(MoneyError::InvalidOutput);
                        }
                    }
                }

                let next_issued = self.issued
                    .checked_add(crate::money::reward(height))
                    .ok_or(MoneyError::ConservationFailed)?;

                if next_issued > MAX_SUPPLY
                    || next_issued != crate::money::supply_at(height)
                {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut ids = Vec::with_capacity(transactions.len());
                for tx in transactions {
                    ids.push(tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)?);
                }
                let transition = transition_id_r32d2(
                    self.ledger.network, self.ledger.checkpoint, parent, height,
                    &ids, reward_output.map(|(id, _, _)| id),
                );
                candidate.continuity.advance(parent, height, transition)?;
                candidate.height = height;
                candidate.issued = next_issued;

                *self = candidate;

                Ok(())
            }
        }

        impl GuardedSettlement {
            fn apply_g2b8(&mut self, parent: Id, height: u64, timestamp: u64, now: u64,
                txs: &[HybridSignedTransaction], reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
                nonce: u64) -> Result<(), MoneyError> {
                self.money.continuity.verify_parent(parent, height)?;
                if now == 0 || txs.len() > MAX_TX_G2B8 { return Err(MoneyError::InvalidContext); }
                let bits = self.next_bits();
                let mut candidate = self.clone();
                candidate.difficulty.accept(height, timestamp, bits, now).map_err(|_| MoneyError::InvalidContext)?;
                let ids = txs.iter().map(|tx| tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
                let transition = transition_id_r32d2(self.money.ledger.network, self.money.ledger.checkpoint,
                    parent, height, &ids, reward.as_ref().map(|r| r.0));
                let hash = work_hash(self.work_tip, transition, timestamp, bits, nonce);
                if !crate::difficulty::valid_legacy_work(&hash, bits) { return Err(MoneyError::InvalidContext); }
                candidate.money.settle_g2b8(parent, height, txs, reward)?;
                let block_work = crate::difficulty::expected_work(bits)
                    .map_err(|_| MoneyError::InvalidContext)?;

                candidate.cumulative_work = candidate.cumulative_work
                    .checked_add(block_work)
                    .ok_or(MoneyError::InvalidContext)?;

                candidate.work_tip = hash;
                *self = candidate;
                Ok(())
            }
        }

        fn encode_block_g2b8(
            block: &BranchBlockR32I<'_>,
        ) -> Result<Vec<u8>, MoneyError> {
            if block.parent == [0;32]
                || block.height == 0
                || block.timestamp == 0
                || block.transactions.len() > MAX_TX_G2B8
            {
                return Err(MoneyError::InvalidContext);
            }

            let mut bytes = MAGIC_G2B8.to_vec();

            append_r32lc(&mut bytes, &block.parent)?;
            append_r32lc(&mut bytes, &block.height.to_be_bytes())?;
            append_r32lc(&mut bytes, &block.timestamp.to_be_bytes())?;
            append_r32lc(&mut bytes, &block.nonce.to_be_bytes())?;

            let count = u32::try_from(block.transactions.len())
                .map_err(|_| MoneyError::InvalidContext)?;

            append_r32lc(&mut bytes, &count.to_be_bytes())?;

            for tx in block.transactions {
                let encoded = tx.canonical_bytes()
                    .map_err(|_| MoneyError::InvalidAuthorization)?;

                if encoded.is_empty()
                    || encoded.len() > MAX_TX_BYTES_R32LC
                {
                    return Err(MoneyError::InvalidContext);
                }

                let length = u32::try_from(encoded.len())
                    .map_err(|_| MoneyError::InvalidContext)?;

                append_r32lc(&mut bytes, &length.to_be_bytes())?;
                append_r32lc(&mut bytes, &encoded)?;
            }

            match &block.reward {
                None => {
                    append_r32lc(&mut bytes, &[0])?;
                }
                Some((id, output, blind)) => {
                    if *id == [0;32] {
                        return Err(MoneyError::InvalidOutput);
                    }

                    append_r32lc(&mut bytes, &[1])?;
                    append_r32lc(&mut bytes, id)?;

                    let descriptor = output.descriptor().encode();

                    append_r32lc(&mut bytes, &descriptor)?;
                    append_r32lc(&mut bytes, output.lower_proof())?;
                    append_r32lc(&mut bytes, output.upper_proof())?;
                    append_r32lc(&mut bytes, &blind.to_bytes())?;
                }
            }

            Ok(bytes)
        }

        impl OwnedBlockR32LC {
            fn decode_g2b8(bytes: &[u8]) -> Result<Self, MoneyError> {
                if bytes.len() > MAX_BLOCK_BYTES_R32LC {
                    return Err(MoneyError::InvalidContext);
                }

                let mut cursor = 0usize;

                if take_r32lc(
                    bytes, &mut cursor, MAGIC_G2B8.len()
                )? != MAGIC_G2B8 {
                    return Err(MoneyError::InvalidContext);
                }

                let parent = array_r32lc::<32>(bytes, &mut cursor)?;

                let height = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let timestamp = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let nonce = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let count = u32::from_be_bytes(
                    array_r32lc::<4>(bytes, &mut cursor)?
                ) as usize;

                if parent == [0;32]
                    || height == 0
                    || timestamp == 0
                    || count > MAX_TX_G2B8
                {
                    return Err(MoneyError::InvalidContext);
                }

                let mut transactions = Vec::with_capacity(count);

                for _ in 0..count {
                    let length = u32::from_be_bytes(
                        array_r32lc::<4>(bytes, &mut cursor)?
                    ) as usize;

                    if length == 0 || length > MAX_TX_BYTES_R32LC {
                        return Err(MoneyError::InvalidContext);
                    }

                    let tx = HybridSignedTransaction::
                        decode_canonical_r32lb(
                            take_r32lc(bytes, &mut cursor, length)?
                        ).map_err(
                            |_| MoneyError::InvalidAuthorization
                        )?;

                    transactions.push(tx);
                }

                let flag = array_r32lc::<1>(bytes, &mut cursor)?[0];

                let reward = match flag {
                    0 => None,
                    1 => {
                        let id = array_r32lc::<32>(
                            bytes, &mut cursor
                        )?;

                        if id == [0;32] {
                            return Err(MoneyError::InvalidOutput);
                        }

                        let descriptor =
                            crate::hybrid_output_r16::CommittedOutput::decode(
                                take_r32lc(
                                    bytes, &mut cursor,
                                    crate::hybrid_output_r16::OUTPUT_ENCODED_SIZE
                                )?
                            ).map_err(|_| MoneyError::InvalidOutput)?;

                        let lower = take_r32lc(
                            bytes, &mut cursor, 672
                        )?.to_vec();

                        let upper = take_r32lc(
                            bytes, &mut cursor, 672
                        )?.to_vec();

                        let blind = Option::<Scalar>::from(
                            Scalar::from_canonical_bytes(
                                array_r32lc::<32>(bytes, &mut cursor)?
                            )
                        ).ok_or(MoneyError::InvalidContext)?;

                        let output = HybridPaymentOutput::new(
                            descriptor, lower, upper
                        ).map_err(|_| MoneyError::InvalidOutput)?;

                        Some((id, output, blind))
                    }
                    _ => return Err(MoneyError::InvalidContext),
                };

                if cursor != bytes.len() {
                    return Err(MoneyError::InvalidContext);
                }

                let value = Self {
                    parent, height, timestamp,
                    transactions, reward, nonce,
                };

                if encode_block_g2b8(&value.borrowed())?
                    .as_slice() != bytes
                {
                    return Err(MoneyError::InvalidContext);
                }

                Ok(value)
            }
        }

        fn signed_block_g2b8<'a>(
            state: &GuardedSettlement,
            height: u64,
            txs: &'a [HybridSignedTransaction],
            reward: &'a HybridPaymentOutput,
        ) -> BranchBlockR32I<'a> {
            let parent = state.money.continuity.tip;
            let timestamp = 100000 + height * 600;
            let reward_id = canonical_reward_id_r32(
                NET_G2B8, parent, height, &reward.descriptor()
            ).unwrap();
            let ids: Vec<Id> = txs.iter().map(|tx| tx.intent().intent_id().unwrap()).collect();
            let transition = transition_id_r32d2(
                NET_G2B8, CHECK_G2B8, parent, height, &ids, Some(reward_id)
            );
            BranchBlockR32I {
                parent, height, timestamp, transactions: txs,
                reward: Some((reward_id, reward, Scalar::from(42u64))),
                nonce: nonce(state, transition, timestamp, true),
            }
        }

        #[test]
        fn r32b5leg2b8_v2_capacity() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 1101;
            const NOW: u64 = 100000 + HEIGHT * 600;
            assert_eq!(crate::block::MAX_TRANSACTIONS, 64);
            assert_eq!(MAX_BLOCK_BYTES_R32LC, 8 * 1024 * 1024);
            assert!(OwnedBlockR32LC::decode_g2b8(&vec![0; MAX_BLOCK_BYTES_R32LC + 1]).is_err());

            let start = Instant::now();
            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public, _) = generate_keys().unwrap();
            let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner, recipient);
            let reward = payment_r32k(owner, REWARD);
            let mut state = GuardedSettlement::new(
                NET_G2B8, CHECK_G2B8, [96;32], 100000
            ).unwrap();
            let mut inputs = Vec::new();

            // Build an isolated, genuine monetary fixture using V1 validation.
            for height in 1..HEIGHT {
                let b = signed_block_g2b8(&state, height, &[], &reward);
                if height <= 1001 {
                    inputs.push(b.reward.as_ref().unwrap().0);
                }
                state.apply(b.parent, b.height, b.timestamp, NOW,
                            b.transactions, b.reward, b.nonce).unwrap();
            }
            assert_eq!(state.money.issued, (HEIGHT - 1) * REWARD);
            assert_eq!(state.money.ledger.active_count(), 1100);
            let make = |input: Id, to: HybridOwner| {
                let intent = HybridIntent::new(
                    NET_G2B8, CHECK_G2B8, vec![input],
                    vec![payment_r32k(to, REWARD)], 0
                ).unwrap();
                let context = SpendContext {
                    network: NET_G2B8, checkpoint: CHECK_G2B8,
                    transaction: intent.intent_id().unwrap(), input,
                    owner: owner.identity(),
                };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                HybridSignedTransaction::new(intent, vec![auth]).unwrap()
            };
            let mut txs = Vec::new();
            for &input in &inputs {
                assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                txs.push(make(input, recipient));
            }
            assert_eq!(txs.len(), 1001);
            println!("G2B8_SETUP_MS={}", start.elapsed().as_millis());
            let baseline = state.clone();

            let over = signed_block_g2b8(&state, HEIGHT, &txs, &reward);
            assert!(encode_block_g2b8(&over).is_err());
            let mut trial = state.clone();
            assert_eq!(trial.apply_g2b8(over.parent, over.height, over.timestamp, NOW,
                       over.transactions, over.reward, over.nonce), Err(MoneyError::InvalidContext));
            assert_eq!(trial, baseline);

            for n in [64usize, 128, 256, 512, 1000] {
                let block = signed_block_g2b8(&state, HEIGHT, &txs[..n], &reward);
                if n > 64 { assert!(encode_block_r32lc(&block).is_err()); }
                let start = Instant::now();
                let bytes = encode_block_g2b8(&block).unwrap();
                let enc_us = start.elapsed().as_micros();
                assert!(bytes.len() <= MAX_BLOCK_BYTES_R32LC);
                assert!(OwnedBlockR32LC::decode(&bytes).is_err());
                if n == 64 {
                    let legacy = encode_block_r32lc(&block).unwrap();
                    assert!(OwnedBlockR32LC::decode(&legacy).is_ok());
                    assert!(OwnedBlockR32LC::decode_g2b8(&legacy).is_err());
                }
                let start = Instant::now();
                let decoded = OwnedBlockR32LC::decode_g2b8(&bytes).unwrap();
                let dec_us = start.elapsed().as_micros();
                assert_eq!(decoded.transactions.len(), n);
                let b = decoded.borrowed();
                let mut trial = state.clone();
                let start = Instant::now();
                trial.apply_g2b8(b.parent, b.height, b.timestamp, NOW,
                                 b.transactions, b.reward, b.nonce).unwrap();
                let validate_us = start.elapsed().as_micros();
                assert_eq!(trial.money.height, HEIGHT);
                assert_eq!(trial.money.issued, HEIGHT * REWARD);
                assert_eq!(trial.money.ledger.active_count(), 1101);
                for (i,input) in inputs.iter().enumerate() {
                    assert_eq!(trial.money.ledger.contains(input), i >= n);
                }
                for tx in &txs[..n] {
                    assert_eq!(tx.intent().fee(), 0);
                    assert!(trial.money.ledger.contains(
                        &tx.intent().output_records().unwrap()[0].id
                    ));
                }
                assert_eq!(state, baseline);
                println!("G2B8|TX={}|BYTES={}|ENCODE_US={}|DECODE_US={}|VALIDATE_US={}",
                         n, bytes.len(), enc_us, dec_us, validate_us);

                if n == 1000 {
                    let mut malformed = bytes.clone();
                    let at = MAGIC_G2B8.len() + 32 + 24;
                    malformed[at..at+4].copy_from_slice(&1001u32.to_be_bytes());
                    assert!(OwnedBlockR32LC::decode_g2b8(&malformed).is_err());
                    assert!(OwnedBlockR32LC::decode_g2b8(&bytes[..bytes.len()-1]).is_err());
                    let mut old = state.clone();
                    assert_eq!(old.apply(b.parent, b.height, b.timestamp, NOW,
                               b.transactions, b.reward, b.nonce), Err(MoneyError::InvalidContext));
                    assert_eq!(old, baseline);
                }
            }

            // A distinct, individually valid conflicting transaction at the end.
            let conflict = make(inputs[0], owner);
            assert_ne!(conflict.intent().intent_id().unwrap(), txs[0].intent().intent_id().unwrap());
            let alone = signed_block_g2b8(&state, HEIGHT, std::slice::from_ref(&conflict), &reward);
            let mut alt = state.clone();
            alt.apply_g2b8(alone.parent, alone.height, alone.timestamp, NOW,
                           alone.transactions, alone.reward, alone.nonce).unwrap();

            txs.truncate(999);
            txs.push(conflict);
            let bad = signed_block_g2b8(&state, HEIGHT, &txs, &reward);
            let raw = encode_block_g2b8(&bad).unwrap();
            let decoded = OwnedBlockR32LC::decode_g2b8(&raw).unwrap();
            let b = decoded.borrowed();
            let mut trial = state.clone();
            assert_eq!(trial.apply_g2b8(b.parent, b.height, b.timestamp, NOW,
                       b.transactions, b.reward, b.nonce), Err(MoneyError::InvalidAuthorization));
            assert_eq!(trial, baseline);
            println!("G2B8_V1_PRESERVED_1001_REJECTED_ATOMIC_CONFLICT_OK");
        }

        // Test-only V2 persistence. The old V1 storage remains untouched.
        const MAGIC_G2B9_STORE: &[u8] = b"NOVBIT/HYBRID/STORE/R32LD/V2";

        fn digest_g2b9(bytes: &[u8]) -> [u8;32] {
            let mut hash = sha2::Sha256::new();
            hash.update(b"NOVBIT/HYBRID/STORAGE/CHECKSUM/V2");
            hash.update(bytes);
            hash.finalize().into()
        }

        fn pack_g2b9(
            block: &BranchBlockR32I<'_>,
        ) -> Result<Vec<u8>, StoreErrorR32LD> {
            let encoded = encode_block_g2b8(block)
                .map_err(|_| StoreErrorR32LD::Format)?;

            if encoded.is_empty()
                || encoded.len() > MAX_BLOCK_BYTES_R32LC
            {
                return Err(StoreErrorR32LD::Limit);
            }

            let mut bytes = MAGIC_G2B9_STORE.to_vec();

            bytes.extend_from_slice(
                &(encoded.len() as u64).to_be_bytes()
            );

            bytes.extend_from_slice(&encoded);

            let checksum = digest_g2b9(&bytes);
            bytes.extend_from_slice(&checksum);

            if bytes.len() > MAX_FILE_R32LD {
                return Err(StoreErrorR32LD::Limit);
            }

            Ok(bytes)
        }

        fn unpack_g2b9(
            bytes: &[u8],
        ) -> Result<OwnedBlockR32LC, StoreErrorR32LD> {
            if bytes.len() > MAX_FILE_R32LD {
                return Err(StoreErrorR32LD::Limit);
            }

            let header = MAGIC_G2B9_STORE.len() + 8;

            if bytes.len() < header + 32 {
                return Err(StoreErrorR32LD::Format);
            }

            if !bytes.starts_with(MAGIC_G2B9_STORE) {
                return Err(StoreErrorR32LD::Format);
            }

            let length = u64::from_be_bytes(
                bytes[MAGIC_G2B9_STORE.len()..header]
                    .try_into()
                    .map_err(|_| StoreErrorR32LD::Format)?
            );

            if length == 0
                || length > MAX_BLOCK_BYTES_R32LC as u64
            {
                return Err(StoreErrorR32LD::Limit);
            }

            let end = header.checked_add(length as usize)
                .ok_or(StoreErrorR32LD::Limit)?;

            if end.checked_add(32) != Some(bytes.len()) {
                return Err(StoreErrorR32LD::Format);
            }

            let checksum = digest_g2b9(&bytes[..end]);

            if checksum.as_slice() != &bytes[end..] {
                return Err(StoreErrorR32LD::Integrity);
            }

            OwnedBlockR32LC::decode_g2b8(&bytes[header..end])
                .map_err(|_| StoreErrorR32LD::Format)
        }

        fn validate_stored_block_g2b9(
            parent: &GuardedSettlement,
            block: &OwnedBlockR32LC,
            now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            let mut candidate = parent.clone();
            let b = block.borrowed();

            candidate.apply_g2b8(
                b.parent,
                b.height,
                b.timestamp,
                now,
                b.transactions,
                b.reward,
                b.nonce,
            ).map_err(|_| StoreErrorR32LD::Consensus)?;

            Ok(candidate)
        }

        fn load_block_g2b9(
            path: &std::path::Path,
            parent: &GuardedSettlement,
            now: u64,
        ) -> Result<(OwnedBlockR32LC, GuardedSettlement), StoreErrorR32LD> {
            use std::io::Read;

            let metadata = std::fs::symlink_metadata(path)
                .map_err(|_| StoreErrorR32LD::Io)?;

            if !metadata.file_type().is_file() {
                return Err(StoreErrorR32LD::Format);
            }

            if metadata.len() > MAX_FILE_R32LD as u64 {
                return Err(StoreErrorR32LD::Limit);
            }

            let file = std::fs::File::open(path)
                .map_err(|_| StoreErrorR32LD::Io)?;

            let mut bytes = Vec::new();

            file.take(MAX_FILE_R32LD as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| StoreErrorR32LD::Io)?;

            let block = unpack_g2b9(&bytes)?;

            let candidate = validate_stored_block_g2b9(
                parent, &block, now
            )?;

            Ok((block, candidate))
        }

        fn save_new_block_g2b9(
            path: &std::path::Path,
            parent: &GuardedSettlement,
            block: &BranchBlockR32I<'_>,
            now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            use std::io::Write;

            let bytes = pack_g2b9(block)?;

            let decoded = unpack_g2b9(&bytes)?;

            let candidate = validate_stored_block_g2b9(
                parent, &decoded, now
            )?;

            let directory = path.parent()
                .ok_or(StoreErrorR32LD::Format)?;

            let name = path.file_name()
                .ok_or(StoreErrorR32LD::Format)?;

            let mut temporary_name = name.to_os_string();
            temporary_name.push(".pending-g2b9");

            let temporary = directory.join(temporary_name);

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        StoreErrorR32LD::Exists
                    } else {
                        StoreErrorR32LD::Io
                    }
                })?;

            let written = file.write_all(&bytes)
                .and_then(|_| file.sync_all());

            drop(file);

            if written.is_err() {
                let _ = std::fs::remove_file(&temporary);
                return Err(StoreErrorR32LD::Io);
            }

            let published = std::fs::hard_link(
                &temporary, path
            );

            let _ = std::fs::remove_file(&temporary);

            published.map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    StoreErrorR32LD::Exists
                } else {
                    StoreErrorR32LD::Io
                }
            })?;

            Ok(candidate)
        }


        fn anchor_g2b9() -> GuardedSettlement {
            GuardedSettlement::new(NET_G2B8, CHECK_G2B8, [96;32], 100000).unwrap()
        }

        fn reference_g2b9(state: &GuardedSettlement) -> TrustedRecoveryR32LEG1 {
            let mut selector = BranchSelectorR32I::new(
                NET_G2B8, CHECK_G2B8, [96;32], 100000
            ).unwrap();
            selector.active = state.clone();
            TrustedRecoveryR32LEG1::capture(&selector)
        }

        fn publication_g2b9(reference: &TrustedRecoveryR32LEG1) -> Vec<u8> {
            let mut bytes = b"NOVBIT/HYBRID/ACTIVE/G2B9/V2".to_vec();
            bytes.extend_from_slice(&encode_reference_r32leg2a(reference));
            let checksum = digest_g2b9(&bytes);
            bytes.extend_from_slice(&checksum);
            bytes
        }

        #[test]
        fn r32b5leg2b9_storage_worker() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            let mode = match std::env::var("NOVBIT_G2B9_MODE") {
                Ok(value) => value,
                Err(_) => return,
            };
            let root = std::path::PathBuf::from(
                std::env::var_os("NOVBIT_G2B9_ROOT").unwrap()
            );
            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 1101;
            const NOW: u64 = 100000 + (HEIGHT + 1) * 600;

            let publication = root.join("active-v2.nvm");
            let final_path = root.join("block-v2-1101.nvb");
            let reference_path = root.join("trusted.test");

            if mode == "write" {
                let (public, secret) = generate_keys().unwrap();
                let owner = HybridOwner::from_public_key(&public).unwrap();
                let (recipient_public, _) = generate_keys().unwrap();
                let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
                assert_ne!(owner, recipient);
                let reward = payment_r32k(owner, REWARD);
                let mut state = anchor_g2b9();
                let mut inputs = Vec::new();

                let start = Instant::now();
                for height in 1..HEIGHT {
                    let b = signed_block_g2b8(&state, height, &[], &reward);
                    if height <= 1000 {
                        inputs.push(b.reward.as_ref().unwrap().0);
                    }
                    let path = root.join(format!("block-v1-{}.nvb", height));
                    state = save_new_block_r32ld(&path, &state, &b, NOW).unwrap();
                }
                println!("G2B9_V1_PREFIX_SAVE_MS={}", start.elapsed().as_millis());

                assert_eq!(state.money.height, 1100);
                assert_eq!(state.money.issued, 1100 * REWARD);
                let make = |input: Id, to: HybridOwner| {
                    let intent = HybridIntent::new(
                        NET_G2B8, CHECK_G2B8, vec![input],
                        vec![payment_r32k(to, REWARD)], 0
                    ).unwrap();
                    let context = SpendContext {
                        network: NET_G2B8, checkpoint: CHECK_G2B8,
                        transaction: intent.intent_id().unwrap(), input,
                        owner: owner.identity(),
                    };
                    let auth = authorize_spend(&context, &public, &secret).unwrap();
                    HybridSignedTransaction::new(intent, vec![auth]).unwrap()
                };

                let mut txs = Vec::new();
                for &input in &inputs {
                    assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                    txs.push(make(input, recipient));
                }
                assert_eq!(txs.len(), 1000);
                let conflict = make(inputs[0], owner);
                assert_ne!(conflict.intent().intent_id().unwrap(),
                           txs[0].intent().intent_id().unwrap());

                // Prove the alternative spend is valid before committing the block.
                let alt_block = signed_block_g2b8(
                    &state, HEIGHT, std::slice::from_ref(&conflict), &reward
                );
                let mut alt = state.clone();
                alt.apply_g2b8(alt_block.parent, alt_block.height, alt_block.timestamp, NOW,
                               alt_block.transactions, alt_block.reward, alt_block.nonce).unwrap();

                let block = signed_block_g2b8(&state, HEIGHT, &txs, &reward);
                let reward_id = block.reward.as_ref().unwrap().0;

                let start = Instant::now();
                let saved = save_new_block_g2b9(&final_path, &state, &block, NOW).unwrap();
                let save_us = start.elapsed().as_micros();
                assert_eq!(saved.money.height, HEIGHT);
                assert_eq!(saved.money.issued, HEIGHT * REWARD);
                assert_eq!(saved.money.ledger.active_count(), 1101);

                let original = std::fs::read(&final_path).unwrap();
                assert!(matches!(unpack_r32ld(&original), Err(StoreErrorR32LD::Format)));
                assert!(matches!(
                    save_new_block_g2b9(&final_path, &state, &block, NOW),
                    Err(StoreErrorR32LD::Exists)
                ));
                assert_eq!(std::fs::read(&final_path).unwrap(), original);
                println!("G2B9_DISK_BYTES={}|SAVE_US={}", original.len(), save_us);

                // Create a corrupted copy, not a modification of the committed file.
                let mut corrupt = original.clone();
                let mid = corrupt.len()/2;
                corrupt[mid] ^= 1;
                write_new_r32leg2a(&root.join("corrupted-v2.test"), &corrupt);
                assert!(matches!(unpack_g2b9(&corrupt), Err(StoreErrorR32LD::Integrity)));
                assert!(unpack_g2b9(&original[..original.len()-1]).is_err());

                let mut ids = Vec::new();
                for input in &inputs {
                    assert!(!saved.money.ledger.contains(input));
                    assert!(saved.money.ledger.known.contains(input));
                    ids.extend_from_slice(input);
                }
                for tx in &txs {
                    let record = tx.intent().output_records().unwrap()[0].id;
                    assert!(saved.money.ledger.contains(&record));
                    ids.extend_from_slice(&record);
                }
                ids.extend_from_slice(&reward_id);
                write_new_r32leg2a(&root.join("ids.test"), &ids);
                write_new_r32leg2a(&root.join("conflict.test"), &conflict.canonical_bytes().unwrap());

                // Test-only trust transfer. This is not a trusted production key store.
                let reference = reference_g2b9(&saved);
                write_new_r32leg2a(&reference_path, &encode_reference_r32leg2a(&reference));
                let pending = root.join("active-v2.pending");
                write_new_r32leg2a(&pending, &publication_g2b9(&reference));
                std::fs::hard_link(&pending, &publication).unwrap();
                std::fs::remove_file(&pending).unwrap();

                write_new_r32leg2a(&root.join("writer.pid"),
                                   std::process::id().to_string().as_bytes());
                write_new_r32leg2a(&root.join("g2b9.ready"), b"G2B9 PUBLISHED");
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            } else if mode == "read" {
                let writer = std::fs::read_to_string(root.join("writer.pid"))
                    .unwrap().parse::<u32>().unwrap();
                assert_ne!(writer, std::process::id());
                let reference = decode_reference_r32leg2a(&std::fs::read(&reference_path).unwrap());
                assert_eq!(reference.network, NET_G2B8);
                assert_eq!(reference.checkpoint, CHECK_G2B8);
                assert_eq!(reference.height, HEIGHT);
                assert_eq!(std::fs::read(&publication).unwrap(), publication_g2b9(&reference));

                let start = Instant::now();
                let mut state = anchor_g2b9();
                for height in 1..HEIGHT {
                    let path = root.join(format!("block-v1-{}.nvb", height));
                    let (_, next) = load_block_r32ld(&path, &state, NOW).unwrap();
                    state = next;
                }
                println!("G2B9_V1_PREFIX_REPLAY_MS={}", start.elapsed().as_millis());
                assert_eq!(state.money.height, 1100);
                let before = state.clone();
                assert!(matches!(
                    load_block_g2b9(&root.join("corrupted-v2.test"), &state, NOW),
                    Err(StoreErrorR32LD::Integrity)
                ));
                assert!(matches!(
                    load_block_g2b9(&root.join("missing-v2.test"), &state, NOW),
                    Err(StoreErrorR32LD::Io)
                ));
                assert_eq!(state, before);

                let start = Instant::now();
                let (decoded, mut restored) = load_block_g2b9(&final_path, &state, NOW).unwrap();
                println!("G2B9_V2_LOAD_US={}", start.elapsed().as_micros());
                assert_eq!(reference_g2b9(&restored), reference);
                assert_eq!(restored.money.height, HEIGHT);
                assert_eq!(restored.money.issued, HEIGHT * REWARD);
                assert_eq!(restored.money.ledger.active_count(), 1101);
                assert_eq!(decoded.transactions.len(), 1000);

                let raw = std::fs::read(root.join("ids.test")).unwrap();
                assert_eq!(raw.len(), 2001 * 32);
                let ids: Vec<Id> = raw.chunks_exact(32).map(|p| p.try_into().unwrap()).collect();
                for (i, tx) in decoded.transactions.iter().enumerate() {
                    assert_eq!(tx.intent().fee(), 0);
                    assert_eq!(tx.intent().inputs(), &[ids[i]]);
                    assert!(!restored.money.ledger.contains(&ids[i]));
                    assert!(restored.money.ledger.known.contains(&ids[i]));
                    assert_eq!(tx.intent().output_records().unwrap()[0].id, ids[i+1000]);
                    assert!(restored.money.ledger.contains(&ids[i+1000]));
                }
                assert!(restored.money.ledger.contains(&ids[2000]));
                assert!(restored.money.maturity.verify_spend(&ids[2000], HEIGHT+99).is_err());
                assert!(restored.money.maturity.verify_spend(&ids[2000], HEIGHT+100).is_ok());

                let conflict = HybridSignedTransaction::decode_canonical_r32lb(
                    &std::fs::read(root.join("conflict.test")).unwrap()
                ).unwrap();
                assert_eq!(conflict.intent().inputs(), &[ids[0]]);
                assert_eq!(conflict.intent().fee(), 0);
                assert_ne!(conflict.intent().intent_id().unwrap(),
                           decoded.transactions[0].intent().intent_id().unwrap());

                let reward = payment_r32k(HybridOwner::from_identity([7;32]).unwrap(), REWARD);
                let before = restored.clone();
                for tx in [&decoded.transactions[0], &conflict] {
                    let b = signed_block_g2b8(
                        &restored, HEIGHT+1, std::slice::from_ref(tx), &reward
                    );
                    assert_eq!(restored.apply_g2b8(b.parent, b.height, b.timestamp, NOW,
                               b.transactions, b.reward, b.nonce), Err(MoneyError::InvalidAuthorization));
                    assert_eq!(restored, before);
                }
                write_new_r32leg2a(&root.join("g2b9.ok"), b"G2B9 RECOVERED");
                println!("G2B9_1000_RESTORED_REPLAY_CONFLICT_CORRUPTION_REJECTED");
            } else {
                panic!("Invalid G2B9 mode");
            }
        }

        #[test]
        fn r32b5leg2b9_storage_crash_recovery() {
            use std::process::Command;
            use std::time::{Duration, Instant};
            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let executable = std::env::current_exe().unwrap();
            let launch = |mode: &str| {
                Command::new(&executable)
                    .arg("r32b5leg2b9_storage_worker")
                    .arg("--nocapture")
                    .arg("--test-threads=1")
                    .env("NOVBIT_G2B9_MODE", mode)
                    .env("NOVBIT_G2B9_ROOT", root)
                    .spawn().unwrap()
            };
            let mut writer = launch("write");
            let deadline = Instant::now() + Duration::from_secs(1200);
            let mut ready = false;
            while Instant::now() < deadline {
                if std::fs::read(root.join("g2b9.ready")).ok().as_deref()
                    == Some(b"G2B9 PUBLISHED".as_slice()) {
                    ready = true;
                    break;
                }
                if writer.try_wait().unwrap().is_some() { break; }
                std::thread::sleep(Duration::from_millis(100));
            }
            let running = writer.try_wait().unwrap().is_none();
            if running { writer.kill().unwrap(); }
            let status = writer.wait().unwrap();
            assert!(ready && running && !status.success(), "Writer stopped before publication");

            let mut reader = launch("read");
            let deadline = Instant::now() + Duration::from_secs(1200);
            let status = loop {
                if let Some(status) = reader.try_wait().unwrap() { break status; }
                if Instant::now() >= deadline {
                    reader.kill().unwrap();
                    reader.wait().unwrap();
                    panic!("Reader timeout");
                }
                std::thread::sleep(Duration::from_millis(100));
            };
            assert!(status.success());
            assert_eq!(std::fs::read(root.join("g2b9.ok")).unwrap(), b"G2B9 RECOVERED");
        }

        // G2B10: test-only optimistic validation on immutable parent state.
        // Reuse the original ledger.apply for every cryptographic check.
        // Never skip an input, proof, balance, owner or signature check.
        struct PreparedG2B10 {
            inputs: BTreeMap<Id, (HybridOwner, Id)>,
            outputs: BTreeMap<Id, (HybridOwner, Id)>,
        }

        fn prepare_tx_g2b10(
            snapshot: &HybridMoneyLedger,
            tx: &HybridSignedTransaction,
        ) -> Result<PreparedG2B10, MoneyError> {
            let mut local = HybridMoneyLedger::new(snapshot.network, snapshot.checkpoint)?;
            for id in tx.intent().inputs() {
                let record = snapshot.active.get(id)
                    .ok_or(MoneyError::InvalidAuthorization)?;
                local.active.insert(*id, *record);
                local.known.insert(*id);
            }
            let inputs = local.active.clone();
            // Include every known output ID relevant to the unchanged apply method.
            for record in tx.intent().output_records().map_err(|_| MoneyError::InvalidOutput)? {
                if snapshot.known.contains(&record.id) {
                    local.known.insert(record.id);
                }
            }
            local.apply(tx)?;
            Ok(PreparedG2B10 { inputs, outputs: local.active })
        }

        fn prepare_batch_g2b10(
            snapshot: &HybridMoneyLedger,
            txs: &[HybridSignedTransaction],
            workers: usize,
        ) -> Result<Vec<PreparedG2B10>, MoneyError> {
            if txs.len() > MAX_TX_G2B8 || workers == 0 || workers > 8 {
                return Err(MoneyError::InvalidContext);
            }
            if txs.is_empty() || workers == 1 {
                return txs.iter().map(|tx| prepare_tx_g2b10(snapshot, tx)).collect();
            }
            let chunk_size = (txs.len() + workers - 1) / workers;
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for chunk in txs.chunks(chunk_size) {
                    handles.push(scope.spawn(move || {
                        chunk.iter().map(|tx| prepare_tx_g2b10(snapshot, tx))
                            .collect::<Result<Vec<_>, MoneyError>>()
                    }));
                }
                let mut prepared = Vec::with_capacity(txs.len());
                // Join in canonical transaction order, not completion order.
                for handle in handles {
                    prepared.extend(handle.join().expect("G2B10 worker panicked")?);
                }
                Ok(prepared)
            })
        }

        fn commit_tx_g2b10(
            ledger: &mut HybridMoneyLedger,
            prepared: PreparedG2B10,
        ) -> Result<(), MoneyError> {
            for (id, record) in &prepared.inputs {
                if ledger.active.get(id) != Some(record) {
                    return Err(MoneyError::InvalidAuthorization);
                }
            }
            for id in prepared.outputs.keys() {
                if ledger.known.contains(id) || ledger.active.contains_key(id) {
                    return Err(MoneyError::KnownOutput);
                }
            }
            for id in prepared.inputs.keys() {
                ledger.active.remove(id);
            }
            for (id, record) in prepared.outputs {
                ledger.known.insert(id);
                ledger.active.insert(id, record);
            }
            Ok(())
        }

        impl HybridSettlementR32 {
            fn settle_g2b10(
                &mut self,
                parent: Id,
                height: u64,
                transactions: &[HybridSignedTransaction],
                reward_output: Option<(Id, &HybridPaymentOutput, Scalar)>,
                workers: usize,
            ) -> Result<(), MoneyError> {

                self.continuity.verify_parent(parent, height)?;
                if self.continuity.height != self.height {
                    return Err(MoneyError::InvalidContext);
                }

                let next_height = self.height
                    .checked_add(1)
                    .ok_or(MoneyError::InvalidContext)?;

                if height != next_height {
                    return Err(MoneyError::InvalidContext);
                }

                if transactions.len() > MAX_TX_G2B8 {
                    return Err(MoneyError::InvalidContext);
                }

                if self.issued != crate::money::supply_at(self.height) {
                    return Err(MoneyError::ConservationFailed);
                }

                let prepared = prepare_batch_g2b10(&self.ledger, transactions, workers)?;
                let mut candidate = self.clone();
                let mut fees = 0u64;

                for (tx, checked) in transactions.iter().zip(prepared) {
                    for id in tx.intent().inputs() {
                        candidate.maturity.verify_spend(id, height)?;
                    }

                    commit_tx_g2b10(&mut candidate.ledger, checked)?;

                    fees = fees.checked_add(tx.intent().fee())
                        .ok_or(MoneyError::InvalidFee)?;

                    if fees > self.issued {
                        return Err(MoneyError::InvalidFee);
                    }

                    for id in tx.intent().inputs() {
                        candidate.maturity.consume(id, height)?;
                    }
                }

                let allowed = crate::money::allowed_coinbase(
                    height, fees
                ).map_err(|_| MoneyError::InvalidContext)?;

                match reward_output {
                    Some((id, output, blind)) => {
                        if id == [0; 32] || allowed == 0 {
                            return Err(MoneyError::InvalidOutput);
                        }

                        if candidate.ledger.known.contains(&id) {
                            return Err(MoneyError::KnownOutput);
                        }

                        verify_hybrid_proofs(output)?;

                        let descriptor = output.descriptor();

                        verify_reward_id_r32(
                            id,
                            self.ledger.network,
                            parent,
                            height,
                            &descriptor,
                        )?;

                        verify_reward_commitment_r32(
                            height,
                            fees,
                            descriptor.commitment(),
                            blind,
                        )?;

                        candidate.maturity.register(id, height)?;

                        candidate.ledger.known.insert(id);

                        candidate.ledger.active.insert(
                            id,
                            (
                                descriptor.owner(),
                                descriptor.commitment(),
                            ),
                        );
                    }

                    None => {
                        if allowed != 0 {
                            return Err(MoneyError::InvalidOutput);
                        }
                    }
                }

                let next_issued = self.issued
                    .checked_add(crate::money::reward(height))
                    .ok_or(MoneyError::ConservationFailed)?;

                if next_issued > MAX_SUPPLY
                    || next_issued != crate::money::supply_at(height)
                {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut ids = Vec::with_capacity(transactions.len());
                for tx in transactions {
                    ids.push(tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)?);
                }
                let transition = transition_id_r32d2(
                    self.ledger.network, self.ledger.checkpoint, parent, height,
                    &ids, reward_output.map(|(id, _, _)| id),
                );
                candidate.continuity.advance(parent, height, transition)?;
                candidate.height = height;
                candidate.issued = next_issued;

                *self = candidate;

                Ok(())
            }
        }

        impl GuardedSettlement {
            fn apply_fast_g2b10(&mut self, parent: Id, height: u64, timestamp: u64, now: u64,
                txs: &[HybridSignedTransaction], reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
                nonce: u64, workers: usize) -> Result<(), MoneyError> {
                self.money.continuity.verify_parent(parent, height)?;
                if now == 0 || txs.len() > MAX_TX_G2B8 { return Err(MoneyError::InvalidContext); }
                let bits = self.next_bits();
                let mut candidate = self.clone();
                candidate.difficulty.accept(height, timestamp, bits, now).map_err(|_| MoneyError::InvalidContext)?;
                let ids = txs.iter().map(|tx| tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
                let transition = transition_id_r32d2(self.money.ledger.network, self.money.ledger.checkpoint,
                    parent, height, &ids, reward.as_ref().map(|r| r.0));
                let hash = work_hash(self.work_tip, transition, timestamp, bits, nonce);
                if !crate::difficulty::valid_legacy_work(&hash, bits) { return Err(MoneyError::InvalidContext); }
                candidate.money.settle_g2b10(parent, height, txs, reward, workers)?;
                let block_work = crate::difficulty::expected_work(bits)
                    .map_err(|_| MoneyError::InvalidContext)?;

                candidate.cumulative_work = candidate.cumulative_work
                    .checked_add(block_work)
                    .ok_or(MoneyError::InvalidContext)?;

                candidate.work_tip = hash;
                *self = candidate;
                Ok(())
            }
        }

        impl GuardedSettlement {
            // If an input depends on an earlier transaction in this block (or
            // prevalidation fails), fall back to the full unchanged sequential
            // validator. Fast path is atomic and never mutates self on failure.
            fn apply_g2b10(&mut self, parent: Id, height: u64, timestamp: u64,
                now: u64, txs: &[HybridSignedTransaction],
                reward: Option<(Id, &HybridPaymentOutput, Scalar)>, nonce: u64,
                workers: usize) -> Result<bool, MoneyError> {
                if workers == 0 || workers > 8 { return Err(MoneyError::InvalidContext); }
                match self.apply_fast_g2b10(parent, height, timestamp, now, txs, reward, nonce, workers) {
                    Ok(()) => Ok(true),
                    Err(_) => {
                        self.apply_g2b8(parent, height, timestamp, now, txs, reward, nonce)?;
                        Ok(false)
                    }
                }
            }
        }


        #[test]
        fn r32b5leg2b10_parallel_validation() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 1101;
            const NOW: u64 = 100000 + HEIGHT * 600;
            assert_eq!(crate::block::MAX_TRANSACTIONS, 64);
            assert_eq!(MAX_BLOCK_BYTES_R32LC, 8 * 1024 * 1024);

            let start = Instant::now();
            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public, recipient_secret) = generate_keys().unwrap();
            let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner, recipient);
            let reward = payment_r32k(owner, REWARD);
            let mut state = GuardedSettlement::new(
                NET_G2B8, CHECK_G2B8, [96;32], 100000
            ).unwrap();
            let mut inputs = Vec::new();

            // Build an isolated, genuine monetary fixture using V1 validation.
            for height in 1..HEIGHT {
                let b = signed_block_g2b8(&state, height, &[], &reward);
                if height <= 1000 {
                    inputs.push(b.reward.as_ref().unwrap().0);
                }
                state.apply(b.parent, b.height, b.timestamp, NOW,
                            b.transactions, b.reward, b.nonce).unwrap();
            }
            assert_eq!(state.money.issued, (HEIGHT - 1) * REWARD);
            assert_eq!(state.money.ledger.active_count(), 1100);
            let make = |input: Id, to: HybridOwner| {
                let intent = HybridIntent::new(
                    NET_G2B8, CHECK_G2B8, vec![input],
                    vec![payment_r32k(to, REWARD)], 0
                ).unwrap();
                let context = SpendContext {
                    network: NET_G2B8, checkpoint: CHECK_G2B8,
                    transaction: intent.intent_id().unwrap(), input,
                    owner: owner.identity(),
                };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                HybridSignedTransaction::new(intent, vec![auth]).unwrap()
            };
            let mut txs = Vec::new();
            for &input in &inputs {
                assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                txs.push(make(input, recipient));
            }
            assert_eq!(txs.len(), 1000);
            println!("G2B10_SETUP_MS={}", start.elapsed().as_millis());
            let baseline = state.clone();

            let block = signed_block_g2b8(&state, HEIGHT, &txs, &reward);
            let bytes = encode_block_g2b8(&block).unwrap();
            let decoded = OwnedBlockR32LC::decode_g2b8(&bytes).unwrap();
            let b = decoded.borrowed();
            assert_eq!(b.transactions.len(), 1000);
            assert!(b.transactions.iter().all(|tx| tx.intent().fee() == 0));
            println!("G2B10_LOGICAL_CPUS={}|TX={}|BYTES={}",
                std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
                b.transactions.len(), bytes.len());

            let mut reference = state.clone();
            reference.apply_g2b8(b.parent, b.height, b.timestamp, NOW,
                b.transactions, b.reward, b.nonce).unwrap();
            let mut baseline_times = Vec::new();
            for _ in 0..3 {
                let mut trial = state.clone();
                let start = Instant::now();
                trial.apply_g2b8(b.parent, b.height, b.timestamp, NOW,
                    b.transactions, b.reward, b.nonce).unwrap();
                baseline_times.push(start.elapsed().as_micros());
                assert_eq!(trial, reference);
            }
            baseline_times.sort_unstable();
            println!("G2B10|MODE=SEQUENTIAL|TX=1000|MIN_US={}|MEDIAN_US={}|MAX_US={}",
                baseline_times[0], baseline_times[1], baseline_times[2]);
            for workers in [1usize, 2, 4, 8] {
                let mut times = Vec::new();
                for _ in 0..3 {
                    let mut trial = state.clone();
                    let start = Instant::now();
                    let fast = trial.apply_g2b10(b.parent, b.height, b.timestamp, NOW,
                        b.transactions, b.reward, b.nonce, workers).unwrap();
                    times.push(start.elapsed().as_micros());
                    assert!(fast, "Unexpected sequential fallback");
                    assert_eq!(trial, reference);
                    assert_eq!(state, baseline);
                }
                times.sort_unstable();
                println!("G2B10|MODE=PARALLEL|WORKERS={}|TX=1000|MIN_US={}|MEDIAN_US={}|MAX_US={}",
                    workers, times[0], times[1], times[2]);
            }

            // Separate signature corruptions: classical and quantum.
            for quantum in [false, true] {
                let mut wire = txs[1].canonical_bytes().unwrap();
                let offset = wire.len() - 3309 - (if quantum { 0 } else { 64 });
                wire[offset] ^= 1;
                let forged = HybridSignedTransaction::decode_canonical_r32lb(&wire).unwrap();
                assert!(matches!(prepare_tx_g2b10(&state.money.ledger, &forged),
                    Err(MoneyError::InvalidAuthorization)));
                let valid = HybridSignedTransaction::decode_canonical_r32lb(
                    &txs[0].canonical_bytes().unwrap()).unwrap();
                let pair = vec![valid, forged];
                let bad = signed_block_g2b8(&state, HEIGHT, &pair, &reward);
                let mut trial = state.clone();
                assert_eq!(trial.apply_g2b10(bad.parent, bad.height, bad.timestamp, NOW,
                    bad.transactions, bad.reward, bad.nonce, 2), Err(MoneyError::InvalidAuthorization));
                assert_eq!(trial, baseline);
                assert_eq!(trial.apply_g2b8(bad.parent, bad.height, bad.timestamp, NOW,
                    bad.transactions, bad.reward, bad.nonce), Err(MoneyError::InvalidAuthorization));
                assert_eq!(trial, baseline);
            }
            println!("G2B10_BOTH_SIGNATURES_REQUIRED");

            // Authentic signatures do not make an invalid monetary proof or
            // nonconserving amount valid. Sign each malformed monetary intent.
            let good_output = payment_r32k(recipient, REWARD);
            let corrupted = HybridPaymentOutput::new(
                good_output.descriptor(), vec![0; PROOF_SIZE],
                good_output.upper_proof().to_vec()).unwrap();
            for (output, expected) in [(corrupted, MoneyError::InvalidProof),
                (payment_r32k(recipient, REWARD + 1), MoneyError::ConservationFailed)] {
                let intent = HybridIntent::new(NET_G2B8, CHECK_G2B8, vec![inputs[1]],
                    vec![output], 0).unwrap();
                let context = SpendContext { network: NET_G2B8, checkpoint: CHECK_G2B8,
                    transaction: intent.intent_id().unwrap(), input: inputs[1], owner: owner.identity() };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                let invalid = HybridSignedTransaction::new(intent, vec![auth]).unwrap();
                invalid.verify_authorization(NET_G2B8, CHECK_G2B8, &state.money.ledger).unwrap();
                assert_eq!(prepare_tx_g2b10(&state.money.ledger, &invalid).err(), Some(expected.clone()));
                let first = HybridSignedTransaction::decode_canonical_r32lb(
                    &txs[0].canonical_bytes().unwrap()).unwrap();
                let pair = vec![first, invalid];
                let bad = signed_block_g2b8(&state, HEIGHT, &pair, &reward);
                let mut trial = state.clone();
                assert_eq!(trial.apply_g2b10(bad.parent, bad.height, bad.timestamp, NOW,
                    bad.transactions, bad.reward, bad.nonce, 2), Err(expected));
                assert_eq!(trial, baseline);
            }
            println!("G2B10_PROOFS_AND_CONSERVATION_REQUIRED");

            // Two valid independent authorizations for the same input must
            // not be committed together, even across worker boundaries.
            let first = HybridSignedTransaction::decode_canonical_r32lb(
                &txs[0].canonical_bytes().unwrap()).unwrap();
            let conflict = make(inputs[0], owner);
            assert_ne!(first.intent().intent_id().unwrap(), conflict.intent().intent_id().unwrap());
            let pair = vec![first, conflict];
            assert!(prepare_batch_g2b10(&state.money.ledger, &pair, 2).is_ok());
            let bad = signed_block_g2b8(&state, HEIGHT, &pair, &reward);
            let mut trial = state.clone();
            assert_eq!(trial.apply_fast_g2b10(bad.parent, bad.height, bad.timestamp, NOW,
                bad.transactions, bad.reward, bad.nonce, 2), Err(MoneyError::InvalidAuthorization));
            assert_eq!(trial, baseline);
            assert_eq!(trial.apply_g2b10(bad.parent, bad.height, bad.timestamp, NOW,
                bad.transactions, bad.reward, bad.nonce, 2), Err(MoneyError::InvalidAuthorization));
            assert_eq!(trial, baseline);
            println!("G2B10_DOUBLE_SPEND_ATOMIC_REJECTED");

            // A legal child spend of an output created in the same block
            // is not available in the parent snapshot: use legacy fallback.
            let first = HybridSignedTransaction::decode_canonical_r32lb(
                &txs[0].canonical_bytes().unwrap()).unwrap();
            let child_input = first.intent().output_records().unwrap()[0].id;
            let intent = HybridIntent::new(NET_G2B8, CHECK_G2B8, vec![child_input],
                vec![payment_r32k(owner, REWARD)], 0).unwrap();
            let context = SpendContext { network: NET_G2B8, checkpoint: CHECK_G2B8,
                transaction: intent.intent_id().unwrap(), input: child_input, owner: recipient.identity() };
            let auth = authorize_spend(&context, &recipient_public, &recipient_secret).unwrap();
            let child = HybridSignedTransaction::new(intent, vec![auth]).unwrap();
            let pair = vec![first, child];
            let dependent = signed_block_g2b8(&state, HEIGHT, &pair, &reward);
            let mut reference = state.clone();
            reference.apply_g2b8(dependent.parent, dependent.height, dependent.timestamp, NOW,
                dependent.transactions, dependent.reward, dependent.nonce).unwrap();
            let mut trial = state.clone();
            assert!(!trial.apply_g2b10(dependent.parent, dependent.height, dependent.timestamp, NOW,
                dependent.transactions, dependent.reward, dependent.nonce, 2).unwrap());
            assert_eq!(trial, reference);
            assert_eq!(state, baseline);
            println!("G2B10_DEPENDENT_SEQUENTIAL_FALLBACK_OK");
            println!("G2B10_FULL_STATE_EQUIVALENCE_OK");
        }

        // G2B11 experimental V3, test-only. Legacy V1 and V2 are unchanged.
        const MAX_TX_G2B11: usize = 2000;
        const MAX_BLOCK_BYTES_G2B11: usize = 16 * 1024 * 1024;
        const MAX_FILE_G2B11: usize = MAX_BLOCK_BYTES_G2B11 + 128;
        const MAGIC_G2B11: &[u8] = b"NOVBIT/HYBRID/BLOCK/R32LC/V3";
        const NET_G2B11: Id = [97;32];
        const CHECK_G2B11: Id = [98;32];

        fn append_g2b11(bytes: &mut Vec<u8>, data: &[u8]) -> Result<(), MoneyError> {
            let size = bytes.len().checked_add(data.len()).ok_or(MoneyError::InvalidContext)?;
            if size > MAX_BLOCK_BYTES_G2B11 { return Err(MoneyError::InvalidContext); }
            bytes.extend_from_slice(data);
            Ok(())
        }

        impl HybridSettlementR32 {
            fn settle_seq_g2b11(
                &mut self,
                parent: Id,
                height: u64,
                transactions: &[HybridSignedTransaction],
                reward_output: Option<(Id, &HybridPaymentOutput, Scalar)>,
            ) -> Result<(), MoneyError> {

                self.continuity.verify_parent(parent, height)?;
                if self.continuity.height != self.height {
                    return Err(MoneyError::InvalidContext);
                }

                let next_height = self.height
                    .checked_add(1)
                    .ok_or(MoneyError::InvalidContext)?;

                if height != next_height {
                    return Err(MoneyError::InvalidContext);
                }

                if transactions.len() > MAX_TX_G2B11 {
                    return Err(MoneyError::InvalidContext);
                }

                if self.issued != crate::money::supply_at(self.height) {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut candidate = self.clone();
                let mut fees = 0u64;

                for tx in transactions {
                    for id in tx.intent().inputs() {
                        candidate.maturity.verify_spend(id, height)?;
                    }

                    candidate.ledger.apply(tx)?;

                    fees = fees.checked_add(tx.intent().fee())
                        .ok_or(MoneyError::InvalidFee)?;

                    if fees > self.issued {
                        return Err(MoneyError::InvalidFee);
                    }

                    for id in tx.intent().inputs() {
                        candidate.maturity.consume(id, height)?;
                    }
                }

                let allowed = crate::money::allowed_coinbase(
                    height, fees
                ).map_err(|_| MoneyError::InvalidContext)?;

                match reward_output {
                    Some((id, output, blind)) => {
                        if id == [0; 32] || allowed == 0 {
                            return Err(MoneyError::InvalidOutput);
                        }

                        if candidate.ledger.known.contains(&id) {
                            return Err(MoneyError::KnownOutput);
                        }

                        verify_hybrid_proofs(output)?;

                        let descriptor = output.descriptor();

                        verify_reward_id_r32(
                            id,
                            self.ledger.network,
                            parent,
                            height,
                            &descriptor,
                        )?;

                        verify_reward_commitment_r32(
                            height,
                            fees,
                            descriptor.commitment(),
                            blind,
                        )?;

                        candidate.maturity.register(id, height)?;

                        candidate.ledger.known.insert(id);

                        candidate.ledger.active.insert(
                            id,
                            (
                                descriptor.owner(),
                                descriptor.commitment(),
                            ),
                        );
                    }

                    None => {
                        if allowed != 0 {
                            return Err(MoneyError::InvalidOutput);
                        }
                    }
                }

                let next_issued = self.issued
                    .checked_add(crate::money::reward(height))
                    .ok_or(MoneyError::ConservationFailed)?;

                if next_issued > MAX_SUPPLY
                    || next_issued != crate::money::supply_at(height)
                {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut ids = Vec::with_capacity(transactions.len());
                for tx in transactions {
                    ids.push(tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)?);
                }
                let transition = transition_id_r32d2(
                    self.ledger.network, self.ledger.checkpoint, parent, height,
                    &ids, reward_output.map(|(id, _, _)| id),
                );
                candidate.continuity.advance(parent, height, transition)?;
                candidate.height = height;
                candidate.issued = next_issued;

                *self = candidate;

                Ok(())
            }
        }

        impl GuardedSettlement {
            fn apply_seq_g2b11(&mut self, parent: Id, height: u64, timestamp: u64, now: u64,
                txs: &[HybridSignedTransaction], reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
                nonce: u64) -> Result<(), MoneyError> {
                self.money.continuity.verify_parent(parent, height)?;
                if now == 0 || txs.len() > MAX_TX_G2B11 { return Err(MoneyError::InvalidContext); }
                // Also enforce the V3 byte cap when called with in-memory objects.
                drop(encode_block_g2b11(&BranchBlockR32I {
                    parent, height, timestamp, nonce, transactions: txs, reward,
                })?);
                let bits = self.next_bits();
                let mut candidate = self.clone();
                candidate.difficulty.accept(height, timestamp, bits, now).map_err(|_| MoneyError::InvalidContext)?;
                let ids = txs.iter().map(|tx| tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
                let transition = transition_id_r32d2(self.money.ledger.network, self.money.ledger.checkpoint,
                    parent, height, &ids, reward.as_ref().map(|r| r.0));
                let hash = work_hash(self.work_tip, transition, timestamp, bits, nonce);
                if !crate::difficulty::valid_legacy_work(&hash, bits) { return Err(MoneyError::InvalidContext); }
                candidate.money.settle_seq_g2b11(parent, height, txs, reward)?;
                let block_work = crate::difficulty::expected_work(bits)
                    .map_err(|_| MoneyError::InvalidContext)?;

                candidate.cumulative_work = candidate.cumulative_work
                    .checked_add(block_work)
                    .ok_or(MoneyError::InvalidContext)?;

                candidate.work_tip = hash;
                *self = candidate;
                Ok(())
            }
        }

        fn encode_block_g2b11(
            block: &BranchBlockR32I<'_>,
        ) -> Result<Vec<u8>, MoneyError> {
            if block.parent == [0;32]
                || block.height == 0
                || block.timestamp == 0
                || block.transactions.len() > MAX_TX_G2B11
            {
                return Err(MoneyError::InvalidContext);
            }

            let mut bytes = MAGIC_G2B11.to_vec();

            append_g2b11(&mut bytes, &block.parent)?;
            append_g2b11(&mut bytes, &block.height.to_be_bytes())?;
            append_g2b11(&mut bytes, &block.timestamp.to_be_bytes())?;
            append_g2b11(&mut bytes, &block.nonce.to_be_bytes())?;

            let count = u32::try_from(block.transactions.len())
                .map_err(|_| MoneyError::InvalidContext)?;

            append_g2b11(&mut bytes, &count.to_be_bytes())?;

            for tx in block.transactions {
                let encoded = tx.canonical_bytes()
                    .map_err(|_| MoneyError::InvalidAuthorization)?;

                if encoded.is_empty()
                    || encoded.len() > MAX_TX_BYTES_R32LC
                {
                    return Err(MoneyError::InvalidContext);
                }

                let length = u32::try_from(encoded.len())
                    .map_err(|_| MoneyError::InvalidContext)?;

                append_g2b11(&mut bytes, &length.to_be_bytes())?;
                append_g2b11(&mut bytes, &encoded)?;
            }

            match &block.reward {
                None => {
                    append_g2b11(&mut bytes, &[0])?;
                }
                Some((id, output, blind)) => {
                    if *id == [0;32] {
                        return Err(MoneyError::InvalidOutput);
                    }

                    append_g2b11(&mut bytes, &[1])?;
                    append_g2b11(&mut bytes, id)?;

                    let descriptor = output.descriptor().encode();

                    append_g2b11(&mut bytes, &descriptor)?;
                    append_g2b11(&mut bytes, output.lower_proof())?;
                    append_g2b11(&mut bytes, output.upper_proof())?;
                    append_g2b11(&mut bytes, &blind.to_bytes())?;
                }
            }

            Ok(bytes)
        }

        impl OwnedBlockR32LC {
            fn decode_g2b11(bytes: &[u8]) -> Result<Self, MoneyError> {
                if bytes.len() > MAX_BLOCK_BYTES_G2B11 {
                    return Err(MoneyError::InvalidContext);
                }

                let mut cursor = 0usize;

                if take_r32lc(
                    bytes, &mut cursor, MAGIC_G2B11.len()
                )? != MAGIC_G2B11 {
                    return Err(MoneyError::InvalidContext);
                }

                let parent = array_r32lc::<32>(bytes, &mut cursor)?;

                let height = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let timestamp = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let nonce = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let count = u32::from_be_bytes(
                    array_r32lc::<4>(bytes, &mut cursor)?
                ) as usize;

                if parent == [0;32]
                    || height == 0
                    || timestamp == 0
                    || count > MAX_TX_G2B11
                {
                    return Err(MoneyError::InvalidContext);
                }

                let mut transactions = Vec::with_capacity(count);

                for _ in 0..count {
                    let length = u32::from_be_bytes(
                        array_r32lc::<4>(bytes, &mut cursor)?
                    ) as usize;

                    if length == 0 || length > MAX_TX_BYTES_R32LC {
                        return Err(MoneyError::InvalidContext);
                    }

                    let tx = HybridSignedTransaction::
                        decode_canonical_r32lb(
                            take_r32lc(bytes, &mut cursor, length)?
                        ).map_err(
                            |_| MoneyError::InvalidAuthorization
                        )?;

                    transactions.push(tx);
                }

                let flag = array_r32lc::<1>(bytes, &mut cursor)?[0];

                let reward = match flag {
                    0 => None,
                    1 => {
                        let id = array_r32lc::<32>(
                            bytes, &mut cursor
                        )?;

                        if id == [0;32] {
                            return Err(MoneyError::InvalidOutput);
                        }

                        let descriptor =
                            crate::hybrid_output_r16::CommittedOutput::decode(
                                take_r32lc(
                                    bytes, &mut cursor,
                                    crate::hybrid_output_r16::OUTPUT_ENCODED_SIZE
                                )?
                            ).map_err(|_| MoneyError::InvalidOutput)?;

                        let lower = take_r32lc(
                            bytes, &mut cursor, 672
                        )?.to_vec();

                        let upper = take_r32lc(
                            bytes, &mut cursor, 672
                        )?.to_vec();

                        let blind = Option::<Scalar>::from(
                            Scalar::from_canonical_bytes(
                                array_r32lc::<32>(bytes, &mut cursor)?
                            )
                        ).ok_or(MoneyError::InvalidContext)?;

                        let output = HybridPaymentOutput::new(
                            descriptor, lower, upper
                        ).map_err(|_| MoneyError::InvalidOutput)?;

                        Some((id, output, blind))
                    }
                    _ => return Err(MoneyError::InvalidContext),
                };

                if cursor != bytes.len() {
                    return Err(MoneyError::InvalidContext);
                }

                let value = Self {
                    parent, height, timestamp,
                    transactions, reward, nonce,
                };

                if encode_block_g2b11(&value.borrowed())?
                    .as_slice() != bytes
                {
                    return Err(MoneyError::InvalidContext);
                }

                Ok(value)
            }
        }

        fn prepare_batch_g2b11(
            snapshot: &HybridMoneyLedger,
            txs: &[HybridSignedTransaction],
            workers: usize,
        ) -> Result<Vec<PreparedG2B10>, MoneyError> {
            if txs.len() > MAX_TX_G2B11 || workers == 0 || workers > 8 {
                return Err(MoneyError::InvalidContext);
            }
            if txs.is_empty() || workers == 1 {
                return txs.iter().map(|tx| prepare_tx_g2b10(snapshot, tx)).collect();
            }
            let chunk_size = (txs.len() + workers - 1) / workers;
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for chunk in txs.chunks(chunk_size) {
                    handles.push(scope.spawn(move || {
                        chunk.iter().map(|tx| prepare_tx_g2b10(snapshot, tx))
                            .collect::<Result<Vec<_>, MoneyError>>()
                    }));
                }
                let mut prepared = Vec::with_capacity(txs.len());
                // Join in canonical transaction order, not completion order.
                for handle in handles {
                    prepared.extend(handle.join().expect("G2B10 worker panicked")?);
                }
                Ok(prepared)
            })
        }

        impl HybridSettlementR32 {
            fn settle_g2b11(
                &mut self,
                parent: Id,
                height: u64,
                transactions: &[HybridSignedTransaction],
                reward_output: Option<(Id, &HybridPaymentOutput, Scalar)>,
                workers: usize,
            ) -> Result<(), MoneyError> {

                self.continuity.verify_parent(parent, height)?;
                if self.continuity.height != self.height {
                    return Err(MoneyError::InvalidContext);
                }

                let next_height = self.height
                    .checked_add(1)
                    .ok_or(MoneyError::InvalidContext)?;

                if height != next_height {
                    return Err(MoneyError::InvalidContext);
                }

                if transactions.len() > MAX_TX_G2B11 {
                    return Err(MoneyError::InvalidContext);
                }

                if self.issued != crate::money::supply_at(self.height) {
                    return Err(MoneyError::ConservationFailed);
                }

                let prepared = prepare_batch_g2b11(&self.ledger, transactions, workers)?;
                let mut candidate = self.clone();
                let mut fees = 0u64;

                for (tx, checked) in transactions.iter().zip(prepared) {
                    for id in tx.intent().inputs() {
                        candidate.maturity.verify_spend(id, height)?;
                    }

                    commit_tx_g2b10(&mut candidate.ledger, checked)?;

                    fees = fees.checked_add(tx.intent().fee())
                        .ok_or(MoneyError::InvalidFee)?;

                    if fees > self.issued {
                        return Err(MoneyError::InvalidFee);
                    }

                    for id in tx.intent().inputs() {
                        candidate.maturity.consume(id, height)?;
                    }
                }

                let allowed = crate::money::allowed_coinbase(
                    height, fees
                ).map_err(|_| MoneyError::InvalidContext)?;

                match reward_output {
                    Some((id, output, blind)) => {
                        if id == [0; 32] || allowed == 0 {
                            return Err(MoneyError::InvalidOutput);
                        }

                        if candidate.ledger.known.contains(&id) {
                            return Err(MoneyError::KnownOutput);
                        }

                        verify_hybrid_proofs(output)?;

                        let descriptor = output.descriptor();

                        verify_reward_id_r32(
                            id,
                            self.ledger.network,
                            parent,
                            height,
                            &descriptor,
                        )?;

                        verify_reward_commitment_r32(
                            height,
                            fees,
                            descriptor.commitment(),
                            blind,
                        )?;

                        candidate.maturity.register(id, height)?;

                        candidate.ledger.known.insert(id);

                        candidate.ledger.active.insert(
                            id,
                            (
                                descriptor.owner(),
                                descriptor.commitment(),
                            ),
                        );
                    }

                    None => {
                        if allowed != 0 {
                            return Err(MoneyError::InvalidOutput);
                        }
                    }
                }

                let next_issued = self.issued
                    .checked_add(crate::money::reward(height))
                    .ok_or(MoneyError::ConservationFailed)?;

                if next_issued > MAX_SUPPLY
                    || next_issued != crate::money::supply_at(height)
                {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut ids = Vec::with_capacity(transactions.len());
                for tx in transactions {
                    ids.push(tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)?);
                }
                let transition = transition_id_r32d2(
                    self.ledger.network, self.ledger.checkpoint, parent, height,
                    &ids, reward_output.map(|(id, _, _)| id),
                );
                candidate.continuity.advance(parent, height, transition)?;
                candidate.height = height;
                candidate.issued = next_issued;

                *self = candidate;

                Ok(())
            }
        }

        impl GuardedSettlement {
            fn apply_fast_g2b11(&mut self, parent: Id, height: u64, timestamp: u64, now: u64,
                txs: &[HybridSignedTransaction], reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
                nonce: u64, workers: usize) -> Result<(), MoneyError> {
                self.money.continuity.verify_parent(parent, height)?;
                if now == 0 || txs.len() > MAX_TX_G2B11 { return Err(MoneyError::InvalidContext); }
                // Also enforce the V3 byte cap when called with in-memory objects.
                drop(encode_block_g2b11(&BranchBlockR32I {
                    parent, height, timestamp, nonce, transactions: txs, reward,
                })?);
                let bits = self.next_bits();
                let mut candidate = self.clone();
                candidate.difficulty.accept(height, timestamp, bits, now).map_err(|_| MoneyError::InvalidContext)?;
                let ids = txs.iter().map(|tx| tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
                let transition = transition_id_r32d2(self.money.ledger.network, self.money.ledger.checkpoint,
                    parent, height, &ids, reward.as_ref().map(|r| r.0));
                let hash = work_hash(self.work_tip, transition, timestamp, bits, nonce);
                if !crate::difficulty::valid_legacy_work(&hash, bits) { return Err(MoneyError::InvalidContext); }
                candidate.money.settle_g2b11(parent, height, txs, reward, workers)?;
                let block_work = crate::difficulty::expected_work(bits)
                    .map_err(|_| MoneyError::InvalidContext)?;

                candidate.cumulative_work = candidate.cumulative_work
                    .checked_add(block_work)
                    .ok_or(MoneyError::InvalidContext)?;

                candidate.work_tip = hash;
                *self = candidate;
                Ok(())
            }
        }

        impl GuardedSettlement {
            // If an input depends on an earlier transaction in this block (or
            // prevalidation fails), fall back to the matching V3 sequential
            // validator. Fast path is atomic and never mutates self on failure.
            fn apply_g2b11(&mut self, parent: Id, height: u64, timestamp: u64,
                now: u64, txs: &[HybridSignedTransaction],
                reward: Option<(Id, &HybridPaymentOutput, Scalar)>, nonce: u64,
                workers: usize) -> Result<bool, MoneyError> {
                if workers == 0 || workers > 8 { return Err(MoneyError::InvalidContext); }
                match self.apply_fast_g2b11(parent, height, timestamp, now, txs, reward, nonce, workers) {
                    Ok(()) => Ok(true),
                    Err(_) => {
                        self.apply_seq_g2b11(parent, height, timestamp, now, txs, reward, nonce)?;
                        Ok(false)
                    }
                }
            }
        }

        // Test-only V3 persistence. The old V1 storage remains untouched.
        const MAGIC_G2B11_STORE: &[u8] = b"NOVBIT/HYBRID/STORE/R32LD/V3";

        fn digest_g2b11(bytes: &[u8]) -> [u8;32] {
            let mut hash = sha2::Sha256::new();
            hash.update(b"NOVBIT/HYBRID/STORAGE/CHECKSUM/V3");
            hash.update(bytes);
            hash.finalize().into()
        }

        fn pack_g2b11(
            block: &BranchBlockR32I<'_>,
        ) -> Result<Vec<u8>, StoreErrorR32LD> {
            let encoded = encode_block_g2b11(block)
                .map_err(|_| StoreErrorR32LD::Format)?;

            if encoded.is_empty()
                || encoded.len() > MAX_BLOCK_BYTES_G2B11
            {
                return Err(StoreErrorR32LD::Limit);
            }

            let mut bytes = MAGIC_G2B11_STORE.to_vec();

            bytes.extend_from_slice(
                &(encoded.len() as u64).to_be_bytes()
            );

            bytes.extend_from_slice(&encoded);

            let checksum = digest_g2b11(&bytes);
            bytes.extend_from_slice(&checksum);

            if bytes.len() > MAX_FILE_G2B11 {
                return Err(StoreErrorR32LD::Limit);
            }

            Ok(bytes)
        }

        fn unpack_g2b11(
            bytes: &[u8],
        ) -> Result<OwnedBlockR32LC, StoreErrorR32LD> {
            if bytes.len() > MAX_FILE_G2B11 {
                return Err(StoreErrorR32LD::Limit);
            }

            let header = MAGIC_G2B11_STORE.len() + 8;

            if bytes.len() < header + 32 {
                return Err(StoreErrorR32LD::Format);
            }

            if !bytes.starts_with(MAGIC_G2B11_STORE) {
                return Err(StoreErrorR32LD::Format);
            }

            let length = u64::from_be_bytes(
                bytes[MAGIC_G2B11_STORE.len()..header]
                    .try_into()
                    .map_err(|_| StoreErrorR32LD::Format)?
            );

            if length == 0
                || length > MAX_BLOCK_BYTES_G2B11 as u64
            {
                return Err(StoreErrorR32LD::Limit);
            }

            let end = header.checked_add(length as usize)
                .ok_or(StoreErrorR32LD::Limit)?;

            if end.checked_add(32) != Some(bytes.len()) {
                return Err(StoreErrorR32LD::Format);
            }

            let checksum = digest_g2b11(&bytes[..end]);

            if checksum.as_slice() != &bytes[end..] {
                return Err(StoreErrorR32LD::Integrity);
            }

            OwnedBlockR32LC::decode_g2b11(&bytes[header..end])
                .map_err(|_| StoreErrorR32LD::Format)
        }

        fn validate_stored_block_g2b11(
            parent: &GuardedSettlement,
            block: &OwnedBlockR32LC,
            now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            let mut candidate = parent.clone();
            let b = block.borrowed();

            candidate.apply_g2b11(
                b.parent,
                b.height,
                b.timestamp,
                now,
                b.transactions,
                b.reward,
                b.nonce, 8,
            ).map_err(|_| StoreErrorR32LD::Consensus)?;

            Ok(candidate)
        }

        fn load_block_g2b11(
            path: &std::path::Path,
            parent: &GuardedSettlement,
            now: u64,
        ) -> Result<(OwnedBlockR32LC, GuardedSettlement), StoreErrorR32LD> {
            use std::io::Read;

            let metadata = std::fs::symlink_metadata(path)
                .map_err(|_| StoreErrorR32LD::Io)?;

            if !metadata.file_type().is_file() {
                return Err(StoreErrorR32LD::Format);
            }

            if metadata.len() > MAX_FILE_G2B11 as u64 {
                return Err(StoreErrorR32LD::Limit);
            }

            let file = std::fs::File::open(path)
                .map_err(|_| StoreErrorR32LD::Io)?;

            let mut bytes = Vec::new();

            file.take(MAX_FILE_G2B11 as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| StoreErrorR32LD::Io)?;

            let block = unpack_g2b11(&bytes)?;

            let candidate = validate_stored_block_g2b11(
                parent, &block, now
            )?;

            Ok((block, candidate))
        }

        fn save_new_block_g2b11(
            path: &std::path::Path,
            parent: &GuardedSettlement,
            block: &BranchBlockR32I<'_>,
            now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            use std::io::Write;

            let bytes = pack_g2b11(block)?;

            let decoded = unpack_g2b11(&bytes)?;

            let candidate = validate_stored_block_g2b11(
                parent, &decoded, now
            )?;

            let directory = path.parent()
                .ok_or(StoreErrorR32LD::Format)?;

            let name = path.file_name()
                .ok_or(StoreErrorR32LD::Format)?;

            let mut temporary_name = name.to_os_string();
            temporary_name.push(".pending-g2b11");

            let temporary = directory.join(temporary_name);

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        StoreErrorR32LD::Exists
                    } else {
                        StoreErrorR32LD::Io
                    }
                })?;

            let written = file.write_all(&bytes)
                .and_then(|_| file.sync_all());

            drop(file);

            if written.is_err() {
                let _ = std::fs::remove_file(&temporary);
                return Err(StoreErrorR32LD::Io);
            }

            let published = std::fs::hard_link(
                &temporary, path
            );

            let _ = std::fs::remove_file(&temporary);

            published.map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    StoreErrorR32LD::Exists
                } else {
                    StoreErrorR32LD::Io
                }
            })?;

            Ok(candidate)
        }


        fn signed_block_g2b11<'a>(
            state: &GuardedSettlement,
            height: u64,
            txs: &'a [HybridSignedTransaction],
            reward: &'a HybridPaymentOutput,
        ) -> BranchBlockR32I<'a> {
            let parent = state.money.continuity.tip;
            let timestamp = 100000 + height * 600;
            let reward_id = canonical_reward_id_r32(
                NET_G2B11, parent, height, &reward.descriptor()
            ).unwrap();
            let ids: Vec<Id> = txs.iter().map(|tx| tx.intent().intent_id().unwrap()).collect();
            let transition = transition_id_r32d2(
                NET_G2B11, CHECK_G2B11, parent, height, &ids, Some(reward_id)
            );
            BranchBlockR32I {
                parent, height, timestamp, transactions: txs,
                reward: Some((reward_id, reward, Scalar::from(42u64))),
                nonce: nonce(state, transition, timestamp, true),
            }
        }


        #[test]
        fn r32b5leg2b11_v3_capacity() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 2101;
            const NOW: u64 = 100000 + HEIGHT * 600;
            assert_eq!(crate::block::MAX_TRANSACTIONS, 64);
            assert_eq!(MAX_BLOCK_BYTES_R32LC, 8 * 1024 * 1024);

            let start = Instant::now();
            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public, _recipient_secret) = generate_keys().unwrap();
            let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner, recipient);
            let reward = payment_r32k(owner, REWARD);
            let mut state = GuardedSettlement::new(
                NET_G2B11, CHECK_G2B11, [99;32], 100000
            ).unwrap();
            let mut inputs = Vec::new();

            // Build an isolated, genuine monetary fixture using V1 validation.
            for height in 1..HEIGHT {
                let b = signed_block_g2b11(&state, height, &[], &reward);
                if height <= 2001 {
                    inputs.push(b.reward.as_ref().unwrap().0);
                }
                state.apply(b.parent, b.height, b.timestamp, NOW,
                            b.transactions, b.reward, b.nonce).unwrap();
            }
            assert_eq!(state.money.issued, (HEIGHT - 1) * REWARD);
            assert_eq!(state.money.ledger.active_count(), 2100);
            let make = |input: Id, to: HybridOwner| {
                let intent = HybridIntent::new(
                    NET_G2B11, CHECK_G2B11, vec![input],
                    vec![payment_r32k(to, REWARD)], 0
                ).unwrap();
                let context = SpendContext {
                    network: NET_G2B11, checkpoint: CHECK_G2B11,
                    transaction: intent.intent_id().unwrap(), input,
                    owner: owner.identity(),
                };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                HybridSignedTransaction::new(intent, vec![auth]).unwrap()
            };
            let mut txs = Vec::new();
            for &input in &inputs {
                assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                txs.push(make(input, recipient));
            }
            assert_eq!(txs.len(), 2001);
            println!("G2B11_SETUP_MS={}", start.elapsed().as_millis());
            let baseline = state.clone();

            assert_eq!(MAX_TX_G2B8, 1000);
            assert_eq!(MAX_TX_G2B11, 2000);
            assert_eq!(MAX_BLOCK_BYTES_G2B11, 16 * 1024 * 1024);
            let over = signed_block_g2b11(&state, HEIGHT, &txs, &reward);
            assert!(encode_block_g2b11(&over).is_err());
            let mut trial = state.clone();
            assert_eq!(trial.apply_g2b11(over.parent, over.height, over.timestamp, NOW,
                over.transactions, over.reward, over.nonce, 8), Err(MoneyError::InvalidContext));
            assert_eq!(trial, baseline);
            println!("G2B11_LIMIT_2001_REJECTED");

            // Separate codec boundaries from cryptographic throughput.
            let mut cap = vec![0u8; MAX_BLOCK_BYTES_G2B11 - 1];
            append_g2b11(&mut cap, &[0]).unwrap();
            assert!(append_g2b11(&mut cap, &[0]).is_err());
            cap.push(0);
            assert!(OwnedBlockR32LC::decode_g2b11(&cap).is_err());
            drop(cap);
            let old_small = signed_block_g2b11(&state, HEIGHT, &txs[..64], &reward);
            let old_wire = encode_block_g2b8(&old_small).unwrap();
            assert!(OwnedBlockR32LC::decode_g2b11(&old_wire).is_err());
            let new_wire = encode_block_g2b11(&old_small).unwrap();
            assert!(OwnedBlockR32LC::decode_g2b8(&new_wire).is_err());
            println!("G2B11_V1_V2_LIMITS_PRESERVED_V3_DOMAIN_SEPARATE");

            for n in [1000usize, 1500, 2000] {
                let block = signed_block_g2b11(&state, HEIGHT, &txs[..n], &reward);
                let start = Instant::now();
                let bytes = encode_block_g2b11(&block).unwrap();
                let encode_us = start.elapsed().as_micros();
                assert!(bytes.len() <= MAX_BLOCK_BYTES_G2B11);
                if n == 2000 { assert!(bytes.len() > MAX_BLOCK_BYTES_R32LC); }
                assert!(OwnedBlockR32LC::decode_g2b8(&bytes).is_err());
                if n > 1000 {
                    let mut legacy = state.clone();
                    assert_eq!(legacy.apply_g2b8(block.parent, block.height, block.timestamp, NOW,
                        block.transactions, block.reward, block.nonce), Err(MoneyError::InvalidContext));
                    assert_eq!(legacy, baseline);
                }
                let start = Instant::now();
                let decoded = OwnedBlockR32LC::decode_g2b11(&bytes).unwrap();
                let decode_us = start.elapsed().as_micros();
                let b = decoded.borrowed();
                assert_eq!(b.transactions.len(), n);
                assert!(b.transactions.iter().all(|tx| tx.intent().fee() == 0));
                let mut reference = state.clone();
                let start = Instant::now();
                reference.apply_seq_g2b11(b.parent, b.height, b.timestamp, NOW,
                    b.transactions, b.reward, b.nonce).unwrap();
                let seq_us = start.elapsed().as_micros();
                assert_eq!(reference.money.height, HEIGHT);
                assert_eq!(reference.money.issued, HEIGHT * REWARD);
                assert_eq!(reference.money.ledger.active_count(), HEIGHT as usize);
                for (i, input) in inputs.iter().enumerate() {
                    assert_eq!(reference.money.ledger.contains(input), i >= n);
                }
                for tx in b.transactions {
                    assert!(reference.money.ledger.contains(&tx.intent().output_records().unwrap()[0].id));
                }
                let mut times = Vec::new();
                for _ in 0..3 {
                    let mut trial = state.clone();
                    let start = Instant::now();
                    assert!(trial.apply_g2b11(b.parent, b.height, b.timestamp, NOW,
                        b.transactions, b.reward, b.nonce, 8).unwrap());
                    times.push(start.elapsed().as_micros());
                    assert_eq!(trial, reference);
                    assert_eq!(state, baseline);
                }
                times.sort_unstable();
                println!("G2B11|TX={}|BYTES={}|ENCODE_US={}|DECODE_US={}|SEQ_US={}|WORKERS=8|PAR_MIN_US={}|PAR_MEDIAN_US={}|PAR_MAX_US={}",
                    n, bytes.len(), encode_us, decode_us, seq_us, times[0], times[1], times[2]);

                if n == 2000 {
                    let mut malformed = bytes.clone();
                    let offset = MAGIC_G2B11.len() + 32 + 24;
                    malformed[offset..offset+4].copy_from_slice(&2001u32.to_be_bytes());
                    assert!(OwnedBlockR32LC::decode_g2b11(&malformed).is_err());
                    assert!(OwnedBlockR32LC::decode_g2b11(&bytes[..bytes.len()-1]).is_err());
                    drop(malformed);
                    // Separate V3 disk format with bounded decoding and checksum.
                    let dir = TempStoreR32LD::new();
                    let path = dir.0.join("v3-2000.nvb");
                    let start = Instant::now();
                    let saved = save_new_block_g2b11(&path, &state, &b, NOW).unwrap();
                    let save_us = start.elapsed().as_micros();
                    assert_eq!(saved, reference);
                    let start = Instant::now();
                    let (_, restored) = load_block_g2b11(&path, &state, NOW).unwrap();
                    let load_us = start.elapsed().as_micros();
                    assert_eq!(restored, reference);
                    let mut raw = std::fs::read(&path).unwrap();
                    assert!(unpack_g2b9(&raw).is_err());
                    let disk_bytes = raw.len();
                    let mid = raw.len()/2;
                    raw[mid] ^= 1;
                    assert!(matches!(unpack_g2b11(&raw), Err(StoreErrorR32LD::Integrity)));
                    assert!(unpack_g2b11(&raw[..raw.len()-1]).is_err());
                    let corrupt = dir.0.join("corrupt.nvb");
                    write_new_r32leg2a(&corrupt, &raw);
                    assert!(matches!(load_block_g2b11(&corrupt, &state, NOW), Err(StoreErrorR32LD::Integrity)));
                    assert_eq!(state, baseline);
                    println!("G2B11_DISK_BYTES={}|SAVE_US={}|LOAD_US={}", disk_bytes, save_us, load_us);
                    println!("G2B11_V3_STORAGE_CORRUPTION_REJECTED");
                }
            }

            // Exercise both signature components through the new V3 path.
            for quantum in [false, true] {
                let mut wire = txs[1].canonical_bytes().unwrap();
                let at = wire.len() - 3309 - (if quantum { 0 } else { 64 });
                wire[at] ^= 1;
                let forged = HybridSignedTransaction::decode_canonical_r32lb(&wire).unwrap();
                let good = HybridSignedTransaction::decode_canonical_r32lb(
                    &txs[0].canonical_bytes().unwrap()).unwrap();
                let pair = vec![good, forged];
                let bad = signed_block_g2b11(&state, HEIGHT, &pair, &reward);
                let mut trial = state.clone();
                assert_eq!(trial.apply_fast_g2b11(bad.parent, bad.height, bad.timestamp, NOW,
                    bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
                assert_eq!(trial, baseline);
                assert_eq!(trial.apply_g2b11(bad.parent, bad.height, bad.timestamp, NOW,
                    bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
                assert_eq!(trial, baseline);
            }
            println!("G2B11_BOTH_SIGNATURES_REQUIRED");

            // At maximum capacity, try a distinct valid second spend of the
            // first input at the opposite end of the parallel batch.
            txs.truncate(1999);
            txs.push(make(inputs[0], owner));
            assert_ne!(txs[0].intent().intent_id().unwrap(), txs[1999].intent().intent_id().unwrap());
            let bad = signed_block_g2b11(&state, HEIGHT, &txs, &reward);
            let mut trial = state.clone();
            assert_eq!(trial.apply_fast_g2b11(bad.parent, bad.height, bad.timestamp, NOW,
                bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
            assert_eq!(trial, baseline);
            assert_eq!(trial.apply_g2b11(bad.parent, bad.height, bad.timestamp, NOW,
                bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
            assert_eq!(trial, baseline);
            println!("G2B11_2000_DOUBLE_SPEND_ATOMIC_REJECTED");
            println!("G2B11_2000_FULL_STATE_EQUIVALENCE_OK");
        }

        fn anchor_g2b12() -> GuardedSettlement {
            GuardedSettlement::new(NET_G2B11, CHECK_G2B11, [99;32], 100000).unwrap()
        }

        fn reference_g2b12(state: &GuardedSettlement) -> TrustedRecoveryR32LEG1 {
            let mut selector = BranchSelectorR32I::new(
                NET_G2B11, CHECK_G2B11, [99;32], 100000
            ).unwrap();
            selector.active = state.clone();
            TrustedRecoveryR32LEG1::capture(&selector)
        }

        // A test-only, canonically ordered fingerprint of the monetary state.
        // It is not a production checkpoint or an external trust anchor.
        fn monetary_fingerprint_g2b12(state: &GuardedSettlement) -> Id {
            let mut h = sha2::Sha256::new();
            h.update(b"NOVBIT/G2B12/TEST/MONETARY/STATE/V1");
            let money = &state.money;
            h.update(money.ledger.network);
            h.update(money.ledger.checkpoint);
            h.update(money.continuity.tip);
            h.update(money.continuity.height.to_be_bytes());
            h.update(money.height.to_be_bytes());
            h.update(money.issued.to_be_bytes());
            h.update((money.ledger.active.len() as u64).to_be_bytes());
            for (id, (owner, commitment)) in &money.ledger.active {
                h.update(id);
                h.update(owner.identity());
                h.update(commitment);
            }
            h.update((money.ledger.known.len() as u64).to_be_bytes());
            for id in &money.ledger.known { h.update(id); }
            h.update((money.maturity.created.len() as u64).to_be_bytes());
            for (id, height) in &money.maturity.created {
                h.update(id);
                h.update(height.to_be_bytes());
            }
            h.update((money.maturity.known.len() as u64).to_be_bytes());
            for id in &money.maturity.known { h.update(id); }
            h.update(state.work_tip);
            h.update(state.cumulative_work.to_be_bytes());
            h.finalize().into()
        }

        fn publication_g2b12(reference: &TrustedRecoveryR32LEG1, fingerprint: Id) -> Vec<u8> {
            let mut bytes = b"NOVBIT/HYBRID/ACTIVE/G2B12/V3".to_vec();
            bytes.extend_from_slice(&encode_reference_r32leg2a(reference));
            bytes.extend_from_slice(&fingerprint);
            let checksum = digest_g2b11(&bytes);
            bytes.extend_from_slice(&checksum);
            bytes
        }

        #[test]
        fn r32b5leg2b12_storage_worker() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            let mode = match std::env::var("NOVBIT_G2B12_MODE") {
                Ok(value) => value,
                Err(_) => return,
            };
            let root = std::path::PathBuf::from(
                std::env::var_os("NOVBIT_G2B12_ROOT").unwrap()
            );
            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 2101;
            const NOW: u64 = 100000 + (HEIGHT + 1) * 600;

            let publication = root.join("active-v3.nvm");
            let final_path = root.join("block-v3-2101.nvb");
            let reference_path = root.join("trusted.test");

            if mode == "write" {
                let (public, secret) = generate_keys().unwrap();
                let owner = HybridOwner::from_public_key(&public).unwrap();
                let (recipient_public, _) = generate_keys().unwrap();
                let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
                assert_ne!(owner, recipient);
                let reward = payment_r32k(owner, REWARD);
                let mut state = anchor_g2b12();
                let mut inputs = Vec::new();

                let start = Instant::now();
                for height in 1..HEIGHT {
                    let b = signed_block_g2b11(&state, height, &[], &reward);
                    if height <= 2000 {
                        inputs.push(b.reward.as_ref().unwrap().0);
                    }
                    let path = root.join(format!("block-v1-{}.nvb", height));
                    state = save_new_block_r32ld(&path, &state, &b, NOW).unwrap();
                }
                println!("G2B12_V1_PREFIX_SAVE_MS={}", start.elapsed().as_millis());

                assert_eq!(state.money.height, 2100);
                assert_eq!(state.money.issued, 2100 * REWARD);
                let make = |input: Id, to: HybridOwner| {
                    let intent = HybridIntent::new(
                        NET_G2B11, CHECK_G2B11, vec![input],
                        vec![payment_r32k(to, REWARD)], 0
                    ).unwrap();
                    let context = SpendContext {
                        network: NET_G2B11, checkpoint: CHECK_G2B11,
                        transaction: intent.intent_id().unwrap(), input,
                        owner: owner.identity(),
                    };
                    let auth = authorize_spend(&context, &public, &secret).unwrap();
                    HybridSignedTransaction::new(intent, vec![auth]).unwrap()
                };

                let mut txs = Vec::new();
                for &input in &inputs {
                    assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                    txs.push(make(input, recipient));
                }
                assert_eq!(txs.len(), 2000);
                let conflict = make(inputs[0], owner);
                assert_ne!(conflict.intent().intent_id().unwrap(),
                           txs[0].intent().intent_id().unwrap());

                // Prove the alternative spend is valid before committing the block.
                let alt_block = signed_block_g2b11(
                    &state, HEIGHT, std::slice::from_ref(&conflict), &reward
                );
                let mut alt = state.clone();
                alt.apply_g2b11(alt_block.parent, alt_block.height, alt_block.timestamp, NOW,
                               alt_block.transactions, alt_block.reward, alt_block.nonce, 8).unwrap();

                let block = signed_block_g2b11(&state, HEIGHT, &txs, &reward);
                let reward_id = block.reward.as_ref().unwrap().0;

                let start = Instant::now();
                let saved = save_new_block_g2b11(&final_path, &state, &block, NOW).unwrap();
                let save_us = start.elapsed().as_micros();
                assert_eq!(saved.money.height, HEIGHT);
                assert_eq!(saved.money.issued, HEIGHT * REWARD);
                assert_eq!(saved.money.ledger.active_count(), 2101);

                let original = std::fs::read(&final_path).unwrap();
                assert!(unpack_r32ld(&original).is_err());
                assert!(unpack_g2b9(&original).is_err());
                assert!(original.len() > MAX_FILE_R32LD);
                assert!(matches!(
                    save_new_block_g2b11(&final_path, &state, &block, NOW),
                    Err(StoreErrorR32LD::Exists)
                ));
                assert_eq!(std::fs::read(&final_path).unwrap(), original);
                println!("G2B12_DISK_BYTES={}|SAVE_US={}", original.len(), save_us);

                // Create a corrupted copy, not a modification of the committed file.
                let mut corrupt = original.clone();
                let mid = corrupt.len()/2;
                corrupt[mid] ^= 1;
                write_new_r32leg2a(&root.join("corrupted-v3.test"), &corrupt);
                assert!(matches!(unpack_g2b11(&corrupt), Err(StoreErrorR32LD::Integrity)));
                assert!(unpack_g2b11(&original[..original.len()-1]).is_err());

                // Tamper with the first quantum signature and recompute the
                // unkeyed storage checksum: the consensus must still reject it.
                let mut forged = original.clone();
                let block_start = MAGIC_G2B11_STORE.len() + 8;
                let len_offset = block_start + MAGIC_G2B11.len() + 32 + 24 + 4;
                let tx_len = u32::from_be_bytes(forged[len_offset..len_offset+4].try_into().unwrap()) as usize;
                let sig_offset = len_offset + 4 + tx_len - 3309;
                forged[sig_offset] ^= 1;
                let checksum_at = forged.len() - 32;
                let checksum = digest_g2b11(&forged[..checksum_at]);
                forged[checksum_at..].copy_from_slice(&checksum);
                assert!(unpack_g2b11(&forged).is_ok());
                write_new_r32leg2a(&root.join("forged-v3.test"), &forged);
                drop(forged);

                let mut ids = Vec::new();
                for input in &inputs {
                    assert!(!saved.money.ledger.contains(input));
                    assert!(saved.money.ledger.known.contains(input));
                    ids.extend_from_slice(input);
                }
                for tx in &txs {
                    let record = tx.intent().output_records().unwrap()[0].id;
                    assert!(saved.money.ledger.contains(&record));
                    ids.extend_from_slice(&record);
                }
                ids.extend_from_slice(&reward_id);
                write_new_r32leg2a(&root.join("ids.test"), &ids);
                write_new_r32leg2a(&root.join("conflict.test"), &conflict.canonical_bytes().unwrap());

                // Test-only trust transfer. This is not a trusted production key store.
                let reference = reference_g2b12(&saved);
                write_new_r32leg2a(&reference_path, &encode_reference_r32leg2a(&reference));
                let fingerprint = monetary_fingerprint_g2b12(&saved);
                write_new_r32leg2a(&root.join("monetary.test"), &fingerprint);
                let pending = root.join("active-v3.pending");
                write_new_r32leg2a(&pending, &publication_g2b12(&reference, fingerprint));
                std::fs::hard_link(&pending, &publication).unwrap();
                std::fs::remove_file(&pending).unwrap();

                write_new_r32leg2a(&root.join("writer.pid"),
                                   std::process::id().to_string().as_bytes());
                write_new_r32leg2a(&root.join("g2b12.ready"), b"G2B12 PUBLISHED");
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            } else if mode == "read" {
                let writer = std::fs::read_to_string(root.join("writer.pid"))
                    .unwrap().parse::<u32>().unwrap();
                assert_ne!(writer, std::process::id());
                let reference = decode_reference_r32leg2a(&std::fs::read(&reference_path).unwrap());
                assert_eq!(reference.network, NET_G2B11);
                assert_eq!(reference.checkpoint, CHECK_G2B11);
                assert_eq!(reference.height, HEIGHT);
                let fingerprint: Id = std::fs::read(root.join("monetary.test")).unwrap().try_into().unwrap();
                assert_eq!(std::fs::read(&publication).unwrap(), publication_g2b12(&reference, fingerprint));

                let start = Instant::now();
                let mut state = anchor_g2b12();
                for height in 1..HEIGHT {
                    let path = root.join(format!("block-v1-{}.nvb", height));
                    let (_, next) = load_block_r32ld(&path, &state, NOW).unwrap();
                    state = next;
                }
                println!("G2B12_V1_PREFIX_REPLAY_MS={}", start.elapsed().as_millis());
                assert_eq!(state.money.height, 2100);
                let before = state.clone();
                assert!(matches!(
                    load_block_g2b11(&root.join("corrupted-v3.test"), &state, NOW),
                    Err(StoreErrorR32LD::Integrity)
                ));
                assert!(matches!(
                    load_block_g2b11(&root.join("missing-v3.test"), &state, NOW),
                    Err(StoreErrorR32LD::Io)
                ));
                assert_eq!(state, before);

                assert!(matches!(load_block_g2b11(&root.join("forged-v3.test"), &state, NOW),
                    Err(StoreErrorR32LD::Consensus)));
                assert_eq!(state, before);
                println!("G2B12_FORGED_SIGNATURE_WITH_VALID_CHECKSUM_REJECTED");

                let start = Instant::now();
                let (decoded, mut restored) = load_block_g2b11(&final_path, &state, NOW).unwrap();
                println!("G2B12_V3_LOAD_US={}", start.elapsed().as_micros());
                assert_eq!(reference_g2b12(&restored), reference);
                assert_eq!(monetary_fingerprint_g2b12(&restored), fingerprint);
                println!("G2B12_MONETARY_STATE_FINGERPRINT_OK");
                assert_eq!(restored.money.height, HEIGHT);
                assert_eq!(restored.money.issued, HEIGHT * REWARD);
                assert_eq!(restored.money.ledger.active_count(), 2101);
                assert_eq!(decoded.transactions.len(), 2000);

                let raw = std::fs::read(root.join("ids.test")).unwrap();
                assert_eq!(raw.len(), 4001 * 32);
                let ids: Vec<Id> = raw.chunks_exact(32).map(|p| p.try_into().unwrap()).collect();
                for (i, tx) in decoded.transactions.iter().enumerate() {
                    assert_eq!(tx.intent().fee(), 0);
                    assert_eq!(tx.intent().inputs(), &[ids[i]]);
                    assert!(!restored.money.ledger.contains(&ids[i]));
                    assert!(restored.money.ledger.known.contains(&ids[i]));
                    assert_eq!(tx.intent().output_records().unwrap()[0].id, ids[i+2000]);
                    assert!(restored.money.ledger.contains(&ids[i+2000]));
                }
                assert!(restored.money.ledger.contains(&ids[4000]));
                assert!(restored.money.maturity.verify_spend(&ids[4000], HEIGHT+99).is_err());
                assert!(restored.money.maturity.verify_spend(&ids[4000], HEIGHT+100).is_ok());

                let conflict = HybridSignedTransaction::decode_canonical_r32lb(
                    &std::fs::read(root.join("conflict.test")).unwrap()
                ).unwrap();
                assert_eq!(conflict.intent().inputs(), &[ids[0]]);
                assert_eq!(conflict.intent().fee(), 0);
                assert_ne!(conflict.intent().intent_id().unwrap(),
                           decoded.transactions[0].intent().intent_id().unwrap());

                let reward = payment_r32k(HybridOwner::from_identity([7;32]).unwrap(), REWARD);
                let before = restored.clone();
                for tx in [&decoded.transactions[0], &conflict] {
                    let b = signed_block_g2b11(
                        &restored, HEIGHT+1, std::slice::from_ref(tx), &reward
                    );
                    assert_eq!(restored.apply_g2b11(b.parent, b.height, b.timestamp, NOW,
                               b.transactions, b.reward, b.nonce, 8), Err(MoneyError::InvalidAuthorization));
                    assert_eq!(restored, before);
                }
                write_new_r32leg2a(&root.join("g2b12.ok"), b"G2B12 RECOVERED");
                println!("G2B12_2000_RESTORED_REPLAY_CONFLICT_CORRUPTION_REJECTED");
            } else {
                panic!("Invalid G2B12 mode");
            }
        }

        #[test]
        fn r32b5leg2b12_storage_crash_recovery() {
            use std::process::Command;
            use std::time::{Duration, Instant};
            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let executable = std::env::current_exe().unwrap();
            let launch = |mode: &str| {
                Command::new(&executable)
                    .arg("r32b5leg2b12_storage_worker")
                    .arg("--nocapture")
                    .arg("--test-threads=1")
                    .env("NOVBIT_G2B12_MODE", mode)
                    .env("NOVBIT_G2B12_ROOT", root)
                    .spawn().unwrap()
            };
            let mut writer = launch("write");
            let deadline = Instant::now() + Duration::from_secs(1200);
            let mut ready = false;
            while Instant::now() < deadline {
                if std::fs::read(root.join("g2b12.ready")).ok().as_deref()
                    == Some(b"G2B12 PUBLISHED".as_slice()) {
                    ready = true;
                    break;
                }
                if writer.try_wait().unwrap().is_some() { break; }
                std::thread::sleep(Duration::from_millis(100));
            }
            let running = writer.try_wait().unwrap().is_none();
            if running { writer.kill().unwrap(); }
            let status = writer.wait().unwrap();
            assert!(ready && running && !status.success(), "Writer stopped before publication");

            let mut reader = launch("read");
            let deadline = Instant::now() + Duration::from_secs(1200);
            let status = loop {
                if let Some(status) = reader.try_wait().unwrap() { break status; }
                if Instant::now() >= deadline {
                    reader.kill().unwrap();
                    reader.wait().unwrap();
                    panic!("Reader timeout");
                }
                std::thread::sleep(Duration::from_millis(100));
            };
            assert!(status.success());
            assert_eq!(std::fs::read(root.join("g2b12.ok")).unwrap(), b"G2B12 RECOVERED");
        }

        // G2B13 experimental V4, test-only. Legacy V1, V2 and V3 are unchanged.
        const MAX_TX_G2B13: usize = 5000;
        const MAX_BLOCK_BYTES_G2B13: usize = 40 * 1024 * 1024;
        const MAX_FILE_G2B13: usize = MAX_BLOCK_BYTES_G2B13 + 128;
        const MAGIC_G2B13: &[u8] = b"NOVBIT/HYBRID/BLOCK/R32LC/V4";
        const NET_G2B13: Id = [100;32];
        const CHECK_G2B13: Id = [101;32];

        fn append_g2b13(bytes: &mut Vec<u8>, data: &[u8]) -> Result<(), MoneyError> {
            let size = bytes.len().checked_add(data.len()).ok_or(MoneyError::InvalidContext)?;
            if size > MAX_BLOCK_BYTES_G2B13 { return Err(MoneyError::InvalidContext); }
            bytes.extend_from_slice(data);
            Ok(())
        }

        impl HybridSettlementR32 {
            fn settle_seq_g2b13(
                &mut self,
                parent: Id,
                height: u64,
                transactions: &[HybridSignedTransaction],
                reward_output: Option<(Id, &HybridPaymentOutput, Scalar)>,
            ) -> Result<(), MoneyError> {

                self.continuity.verify_parent(parent, height)?;
                if self.continuity.height != self.height {
                    return Err(MoneyError::InvalidContext);
                }

                let next_height = self.height
                    .checked_add(1)
                    .ok_or(MoneyError::InvalidContext)?;

                if height != next_height {
                    return Err(MoneyError::InvalidContext);
                }

                if transactions.len() > MAX_TX_G2B13 {
                    return Err(MoneyError::InvalidContext);
                }

                if self.issued != crate::money::supply_at(self.height) {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut candidate = self.clone();
                let mut fees = 0u64;

                for tx in transactions {
                    for id in tx.intent().inputs() {
                        candidate.maturity.verify_spend(id, height)?;
                    }

                    candidate.ledger.apply(tx)?;

                    fees = fees.checked_add(tx.intent().fee())
                        .ok_or(MoneyError::InvalidFee)?;

                    if fees > self.issued {
                        return Err(MoneyError::InvalidFee);
                    }

                    for id in tx.intent().inputs() {
                        candidate.maturity.consume(id, height)?;
                    }
                }

                let allowed = crate::money::allowed_coinbase(
                    height, fees
                ).map_err(|_| MoneyError::InvalidContext)?;

                match reward_output {
                    Some((id, output, blind)) => {
                        if id == [0; 32] || allowed == 0 {
                            return Err(MoneyError::InvalidOutput);
                        }

                        if candidate.ledger.known.contains(&id) {
                            return Err(MoneyError::KnownOutput);
                        }

                        verify_hybrid_proofs(output)?;

                        let descriptor = output.descriptor();

                        verify_reward_id_r32(
                            id,
                            self.ledger.network,
                            parent,
                            height,
                            &descriptor,
                        )?;

                        verify_reward_commitment_r32(
                            height,
                            fees,
                            descriptor.commitment(),
                            blind,
                        )?;

                        candidate.maturity.register(id, height)?;

                        candidate.ledger.known.insert(id);

                        candidate.ledger.active.insert(
                            id,
                            (
                                descriptor.owner(),
                                descriptor.commitment(),
                            ),
                        );
                    }

                    None => {
                        if allowed != 0 {
                            return Err(MoneyError::InvalidOutput);
                        }
                    }
                }

                let next_issued = self.issued
                    .checked_add(crate::money::reward(height))
                    .ok_or(MoneyError::ConservationFailed)?;

                if next_issued > MAX_SUPPLY
                    || next_issued != crate::money::supply_at(height)
                {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut ids = Vec::with_capacity(transactions.len());
                for tx in transactions {
                    ids.push(tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)?);
                }
                let transition = transition_id_r32d2(
                    self.ledger.network, self.ledger.checkpoint, parent, height,
                    &ids, reward_output.map(|(id, _, _)| id),
                );
                candidate.continuity.advance(parent, height, transition)?;
                candidate.height = height;
                candidate.issued = next_issued;

                *self = candidate;

                Ok(())
            }
        }

        impl GuardedSettlement {
            fn apply_seq_g2b13(&mut self, parent: Id, height: u64, timestamp: u64, now: u64,
                txs: &[HybridSignedTransaction], reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
                nonce: u64) -> Result<(), MoneyError> {
                self.money.continuity.verify_parent(parent, height)?;
                if now == 0 || txs.len() > MAX_TX_G2B13 { return Err(MoneyError::InvalidContext); }
                // Also enforce the V4 byte cap when called with in-memory objects.
                drop(encode_block_g2b13(&BranchBlockR32I {
                    parent, height, timestamp, nonce, transactions: txs, reward,
                })?);
                let bits = self.next_bits();
                let mut candidate = self.clone();
                candidate.difficulty.accept(height, timestamp, bits, now).map_err(|_| MoneyError::InvalidContext)?;
                let ids = txs.iter().map(|tx| tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
                let transition = transition_id_r32d2(self.money.ledger.network, self.money.ledger.checkpoint,
                    parent, height, &ids, reward.as_ref().map(|r| r.0));
                let hash = work_hash(self.work_tip, transition, timestamp, bits, nonce);
                if !crate::difficulty::valid_legacy_work(&hash, bits) { return Err(MoneyError::InvalidContext); }
                candidate.money.settle_seq_g2b13(parent, height, txs, reward)?;
                let block_work = crate::difficulty::expected_work(bits)
                    .map_err(|_| MoneyError::InvalidContext)?;

                candidate.cumulative_work = candidate.cumulative_work
                    .checked_add(block_work)
                    .ok_or(MoneyError::InvalidContext)?;

                candidate.work_tip = hash;
                *self = candidate;
                Ok(())
            }
        }

        fn encode_block_g2b13(
            block: &BranchBlockR32I<'_>,
        ) -> Result<Vec<u8>, MoneyError> {
            if block.parent == [0;32]
                || block.height == 0
                || block.timestamp == 0
                || block.transactions.len() > MAX_TX_G2B13
            {
                return Err(MoneyError::InvalidContext);
            }

            let mut bytes = MAGIC_G2B13.to_vec();

            append_g2b13(&mut bytes, &block.parent)?;
            append_g2b13(&mut bytes, &block.height.to_be_bytes())?;
            append_g2b13(&mut bytes, &block.timestamp.to_be_bytes())?;
            append_g2b13(&mut bytes, &block.nonce.to_be_bytes())?;

            let count = u32::try_from(block.transactions.len())
                .map_err(|_| MoneyError::InvalidContext)?;

            append_g2b13(&mut bytes, &count.to_be_bytes())?;

            for tx in block.transactions {
                let encoded = tx.canonical_bytes()
                    .map_err(|_| MoneyError::InvalidAuthorization)?;

                if encoded.is_empty()
                    || encoded.len() > MAX_TX_BYTES_R32LC
                {
                    return Err(MoneyError::InvalidContext);
                }

                let length = u32::try_from(encoded.len())
                    .map_err(|_| MoneyError::InvalidContext)?;

                append_g2b13(&mut bytes, &length.to_be_bytes())?;
                append_g2b13(&mut bytes, &encoded)?;
            }

            match &block.reward {
                None => {
                    append_g2b13(&mut bytes, &[0])?;
                }
                Some((id, output, blind)) => {
                    if *id == [0;32] {
                        return Err(MoneyError::InvalidOutput);
                    }

                    append_g2b13(&mut bytes, &[1])?;
                    append_g2b13(&mut bytes, id)?;

                    let descriptor = output.descriptor().encode();

                    append_g2b13(&mut bytes, &descriptor)?;
                    append_g2b13(&mut bytes, output.lower_proof())?;
                    append_g2b13(&mut bytes, output.upper_proof())?;
                    append_g2b13(&mut bytes, &blind.to_bytes())?;
                }
            }

            Ok(bytes)
        }

        impl OwnedBlockR32LC {
            fn decode_g2b13(bytes: &[u8]) -> Result<Self, MoneyError> {
                if bytes.len() > MAX_BLOCK_BYTES_G2B13 {
                    return Err(MoneyError::InvalidContext);
                }

                let mut cursor = 0usize;

                if take_r32lc(
                    bytes, &mut cursor, MAGIC_G2B13.len()
                )? != MAGIC_G2B13 {
                    return Err(MoneyError::InvalidContext);
                }

                let parent = array_r32lc::<32>(bytes, &mut cursor)?;

                let height = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let timestamp = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let nonce = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let count = u32::from_be_bytes(
                    array_r32lc::<4>(bytes, &mut cursor)?
                ) as usize;

                if parent == [0;32]
                    || height == 0
                    || timestamp == 0
                    || count > MAX_TX_G2B13
                {
                    return Err(MoneyError::InvalidContext);
                }

                let mut transactions = Vec::with_capacity(count);

                for _ in 0..count {
                    let length = u32::from_be_bytes(
                        array_r32lc::<4>(bytes, &mut cursor)?
                    ) as usize;

                    if length == 0 || length > MAX_TX_BYTES_R32LC {
                        return Err(MoneyError::InvalidContext);
                    }

                    let tx = HybridSignedTransaction::
                        decode_canonical_r32lb(
                            take_r32lc(bytes, &mut cursor, length)?
                        ).map_err(
                            |_| MoneyError::InvalidAuthorization
                        )?;

                    transactions.push(tx);
                }

                let flag = array_r32lc::<1>(bytes, &mut cursor)?[0];

                let reward = match flag {
                    0 => None,
                    1 => {
                        let id = array_r32lc::<32>(
                            bytes, &mut cursor
                        )?;

                        if id == [0;32] {
                            return Err(MoneyError::InvalidOutput);
                        }

                        let descriptor =
                            crate::hybrid_output_r16::CommittedOutput::decode(
                                take_r32lc(
                                    bytes, &mut cursor,
                                    crate::hybrid_output_r16::OUTPUT_ENCODED_SIZE
                                )?
                            ).map_err(|_| MoneyError::InvalidOutput)?;

                        let lower = take_r32lc(
                            bytes, &mut cursor, 672
                        )?.to_vec();

                        let upper = take_r32lc(
                            bytes, &mut cursor, 672
                        )?.to_vec();

                        let blind = Option::<Scalar>::from(
                            Scalar::from_canonical_bytes(
                                array_r32lc::<32>(bytes, &mut cursor)?
                            )
                        ).ok_or(MoneyError::InvalidContext)?;

                        let output = HybridPaymentOutput::new(
                            descriptor, lower, upper
                        ).map_err(|_| MoneyError::InvalidOutput)?;

                        Some((id, output, blind))
                    }
                    _ => return Err(MoneyError::InvalidContext),
                };

                if cursor != bytes.len() {
                    return Err(MoneyError::InvalidContext);
                }

                let value = Self {
                    parent, height, timestamp,
                    transactions, reward, nonce,
                };

                if encode_block_g2b13(&value.borrowed())?
                    .as_slice() != bytes
                {
                    return Err(MoneyError::InvalidContext);
                }

                Ok(value)
            }
        }

        fn prepare_batch_g2b13(
            snapshot: &HybridMoneyLedger,
            txs: &[HybridSignedTransaction],
            workers: usize,
        ) -> Result<Vec<PreparedG2B10>, MoneyError> {
            if txs.len() > MAX_TX_G2B13 || workers == 0 || workers > 8 {
                return Err(MoneyError::InvalidContext);
            }
            if txs.is_empty() || workers == 1 {
                return txs.iter().map(|tx| prepare_tx_g2b10(snapshot, tx)).collect();
            }
            let chunk_size = (txs.len() + workers - 1) / workers;
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for chunk in txs.chunks(chunk_size) {
                    handles.push(scope.spawn(move || {
                        chunk.iter().map(|tx| prepare_tx_g2b10(snapshot, tx))
                            .collect::<Result<Vec<_>, MoneyError>>()
                    }));
                }
                let mut prepared = Vec::with_capacity(txs.len());
                // Join in canonical transaction order, not completion order.
                for handle in handles {
                    prepared.extend(handle.join().expect("G2B10 worker panicked")?);
                }
                Ok(prepared)
            })
        }

        impl HybridSettlementR32 {
            fn settle_g2b13(
                &mut self,
                parent: Id,
                height: u64,
                transactions: &[HybridSignedTransaction],
                reward_output: Option<(Id, &HybridPaymentOutput, Scalar)>,
                workers: usize,
            ) -> Result<(), MoneyError> {

                self.continuity.verify_parent(parent, height)?;
                if self.continuity.height != self.height {
                    return Err(MoneyError::InvalidContext);
                }

                let next_height = self.height
                    .checked_add(1)
                    .ok_or(MoneyError::InvalidContext)?;

                if height != next_height {
                    return Err(MoneyError::InvalidContext);
                }

                if transactions.len() > MAX_TX_G2B13 {
                    return Err(MoneyError::InvalidContext);
                }

                if self.issued != crate::money::supply_at(self.height) {
                    return Err(MoneyError::ConservationFailed);
                }

                let prepared = prepare_batch_g2b13(&self.ledger, transactions, workers)?;
                let mut candidate = self.clone();
                let mut fees = 0u64;

                for (tx, checked) in transactions.iter().zip(prepared) {
                    for id in tx.intent().inputs() {
                        candidate.maturity.verify_spend(id, height)?;
                    }

                    commit_tx_g2b10(&mut candidate.ledger, checked)?;

                    fees = fees.checked_add(tx.intent().fee())
                        .ok_or(MoneyError::InvalidFee)?;

                    if fees > self.issued {
                        return Err(MoneyError::InvalidFee);
                    }

                    for id in tx.intent().inputs() {
                        candidate.maturity.consume(id, height)?;
                    }
                }

                let allowed = crate::money::allowed_coinbase(
                    height, fees
                ).map_err(|_| MoneyError::InvalidContext)?;

                match reward_output {
                    Some((id, output, blind)) => {
                        if id == [0; 32] || allowed == 0 {
                            return Err(MoneyError::InvalidOutput);
                        }

                        if candidate.ledger.known.contains(&id) {
                            return Err(MoneyError::KnownOutput);
                        }

                        verify_hybrid_proofs(output)?;

                        let descriptor = output.descriptor();

                        verify_reward_id_r32(
                            id,
                            self.ledger.network,
                            parent,
                            height,
                            &descriptor,
                        )?;

                        verify_reward_commitment_r32(
                            height,
                            fees,
                            descriptor.commitment(),
                            blind,
                        )?;

                        candidate.maturity.register(id, height)?;

                        candidate.ledger.known.insert(id);

                        candidate.ledger.active.insert(
                            id,
                            (
                                descriptor.owner(),
                                descriptor.commitment(),
                            ),
                        );
                    }

                    None => {
                        if allowed != 0 {
                            return Err(MoneyError::InvalidOutput);
                        }
                    }
                }

                let next_issued = self.issued
                    .checked_add(crate::money::reward(height))
                    .ok_or(MoneyError::ConservationFailed)?;

                if next_issued > MAX_SUPPLY
                    || next_issued != crate::money::supply_at(height)
                {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut ids = Vec::with_capacity(transactions.len());
                for tx in transactions {
                    ids.push(tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)?);
                }
                let transition = transition_id_r32d2(
                    self.ledger.network, self.ledger.checkpoint, parent, height,
                    &ids, reward_output.map(|(id, _, _)| id),
                );
                candidate.continuity.advance(parent, height, transition)?;
                candidate.height = height;
                candidate.issued = next_issued;

                *self = candidate;

                Ok(())
            }
        }

        impl GuardedSettlement {
            fn apply_fast_g2b13(&mut self, parent: Id, height: u64, timestamp: u64, now: u64,
                txs: &[HybridSignedTransaction], reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
                nonce: u64, workers: usize) -> Result<(), MoneyError> {
                self.money.continuity.verify_parent(parent, height)?;
                if now == 0 || txs.len() > MAX_TX_G2B13 { return Err(MoneyError::InvalidContext); }
                // Also enforce the V4 byte cap when called with in-memory objects.
                drop(encode_block_g2b13(&BranchBlockR32I {
                    parent, height, timestamp, nonce, transactions: txs, reward,
                })?);
                let bits = self.next_bits();
                let mut candidate = self.clone();
                candidate.difficulty.accept(height, timestamp, bits, now).map_err(|_| MoneyError::InvalidContext)?;
                let ids = txs.iter().map(|tx| tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
                let transition = transition_id_r32d2(self.money.ledger.network, self.money.ledger.checkpoint,
                    parent, height, &ids, reward.as_ref().map(|r| r.0));
                let hash = work_hash(self.work_tip, transition, timestamp, bits, nonce);
                if !crate::difficulty::valid_legacy_work(&hash, bits) { return Err(MoneyError::InvalidContext); }
                candidate.money.settle_g2b13(parent, height, txs, reward, workers)?;
                let block_work = crate::difficulty::expected_work(bits)
                    .map_err(|_| MoneyError::InvalidContext)?;

                candidate.cumulative_work = candidate.cumulative_work
                    .checked_add(block_work)
                    .ok_or(MoneyError::InvalidContext)?;

                candidate.work_tip = hash;
                *self = candidate;
                Ok(())
            }
        }

        impl GuardedSettlement {
            // If an input depends on an earlier transaction in this block (or
            // prevalidation fails), fall back to the matching V4 sequential
            // validator. Fast path is atomic and never mutates self on failure.
            fn apply_g2b13(&mut self, parent: Id, height: u64, timestamp: u64,
                now: u64, txs: &[HybridSignedTransaction],
                reward: Option<(Id, &HybridPaymentOutput, Scalar)>, nonce: u64,
                workers: usize) -> Result<bool, MoneyError> {
                if workers == 0 || workers > 8 { return Err(MoneyError::InvalidContext); }
                match self.apply_fast_g2b13(parent, height, timestamp, now, txs, reward, nonce, workers) {
                    Ok(()) => Ok(true),
                    Err(_) => {
                        self.apply_seq_g2b13(parent, height, timestamp, now, txs, reward, nonce)?;
                        Ok(false)
                    }
                }
            }
        }

        // Test-only V4 persistence. The old V1 storage remains untouched.
        const MAGIC_G2B13_STORE: &[u8] = b"NOVBIT/HYBRID/STORE/R32LD/V4";

        fn digest_g2b13(bytes: &[u8]) -> [u8;32] {
            let mut hash = sha2::Sha256::new();
            hash.update(b"NOVBIT/HYBRID/STORAGE/CHECKSUM/V4");
            hash.update(bytes);
            hash.finalize().into()
        }

        fn pack_g2b13(
            block: &BranchBlockR32I<'_>,
        ) -> Result<Vec<u8>, StoreErrorR32LD> {
            let encoded = encode_block_g2b13(block)
                .map_err(|_| StoreErrorR32LD::Format)?;

            if encoded.is_empty()
                || encoded.len() > MAX_BLOCK_BYTES_G2B13
            {
                return Err(StoreErrorR32LD::Limit);
            }

            let mut bytes = MAGIC_G2B13_STORE.to_vec();

            bytes.extend_from_slice(
                &(encoded.len() as u64).to_be_bytes()
            );

            bytes.extend_from_slice(&encoded);

            let checksum = digest_g2b13(&bytes);
            bytes.extend_from_slice(&checksum);

            if bytes.len() > MAX_FILE_G2B13 {
                return Err(StoreErrorR32LD::Limit);
            }

            Ok(bytes)
        }

        fn unpack_g2b13(
            bytes: &[u8],
        ) -> Result<OwnedBlockR32LC, StoreErrorR32LD> {
            if bytes.len() > MAX_FILE_G2B13 {
                return Err(StoreErrorR32LD::Limit);
            }

            let header = MAGIC_G2B13_STORE.len() + 8;

            if bytes.len() < header + 32 {
                return Err(StoreErrorR32LD::Format);
            }

            if !bytes.starts_with(MAGIC_G2B13_STORE) {
                return Err(StoreErrorR32LD::Format);
            }

            let length = u64::from_be_bytes(
                bytes[MAGIC_G2B13_STORE.len()..header]
                    .try_into()
                    .map_err(|_| StoreErrorR32LD::Format)?
            );

            if length == 0
                || length > MAX_BLOCK_BYTES_G2B13 as u64
            {
                return Err(StoreErrorR32LD::Limit);
            }

            let end = header.checked_add(length as usize)
                .ok_or(StoreErrorR32LD::Limit)?;

            if end.checked_add(32) != Some(bytes.len()) {
                return Err(StoreErrorR32LD::Format);
            }

            let checksum = digest_g2b13(&bytes[..end]);

            if checksum.as_slice() != &bytes[end..] {
                return Err(StoreErrorR32LD::Integrity);
            }

            OwnedBlockR32LC::decode_g2b13(&bytes[header..end])
                .map_err(|_| StoreErrorR32LD::Format)
        }

        fn validate_stored_block_g2b13(
            parent: &GuardedSettlement,
            block: &OwnedBlockR32LC,
            now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            let mut candidate = parent.clone();
            let b = block.borrowed();

            candidate.apply_g2b13(
                b.parent,
                b.height,
                b.timestamp,
                now,
                b.transactions,
                b.reward,
                b.nonce, 8,
            ).map_err(|_| StoreErrorR32LD::Consensus)?;

            Ok(candidate)
        }

        fn load_block_g2b13(
            path: &std::path::Path,
            parent: &GuardedSettlement,
            now: u64,
        ) -> Result<(OwnedBlockR32LC, GuardedSettlement), StoreErrorR32LD> {
            use std::io::Read;

            let metadata = std::fs::symlink_metadata(path)
                .map_err(|_| StoreErrorR32LD::Io)?;

            if !metadata.file_type().is_file() {
                return Err(StoreErrorR32LD::Format);
            }

            if metadata.len() > MAX_FILE_G2B13 as u64 {
                return Err(StoreErrorR32LD::Limit);
            }

            let file = std::fs::File::open(path)
                .map_err(|_| StoreErrorR32LD::Io)?;

            let mut bytes = Vec::new();

            file.take(MAX_FILE_G2B13 as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| StoreErrorR32LD::Io)?;

            let block = unpack_g2b13(&bytes)?;

            let candidate = validate_stored_block_g2b13(
                parent, &block, now
            )?;

            Ok((block, candidate))
        }

        fn save_new_block_g2b13(
            path: &std::path::Path,
            parent: &GuardedSettlement,
            block: &BranchBlockR32I<'_>,
            now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            use std::io::Write;

            let bytes = pack_g2b13(block)?;

            let decoded = unpack_g2b13(&bytes)?;

            let candidate = validate_stored_block_g2b13(
                parent, &decoded, now
            )?;

            let directory = path.parent()
                .ok_or(StoreErrorR32LD::Format)?;

            let name = path.file_name()
                .ok_or(StoreErrorR32LD::Format)?;

            let mut temporary_name = name.to_os_string();
            temporary_name.push(".pending-g2b13");

            let temporary = directory.join(temporary_name);

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        StoreErrorR32LD::Exists
                    } else {
                        StoreErrorR32LD::Io
                    }
                })?;

            let written = file.write_all(&bytes)
                .and_then(|_| file.sync_all());

            drop(file);

            if written.is_err() {
                let _ = std::fs::remove_file(&temporary);
                return Err(StoreErrorR32LD::Io);
            }

            let published = std::fs::hard_link(
                &temporary, path
            );

            let _ = std::fs::remove_file(&temporary);

            published.map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    StoreErrorR32LD::Exists
                } else {
                    StoreErrorR32LD::Io
                }
            })?;

            Ok(candidate)
        }


        fn signed_block_g2b13<'a>(
            state: &GuardedSettlement,
            height: u64,
            txs: &'a [HybridSignedTransaction],
            reward: &'a HybridPaymentOutput,
        ) -> BranchBlockR32I<'a> {
            let parent = state.money.continuity.tip;
            let timestamp = 100000 + height * 600;
            let reward_id = canonical_reward_id_r32(
                NET_G2B13, parent, height, &reward.descriptor()
            ).unwrap();
            let ids: Vec<Id> = txs.iter().map(|tx| tx.intent().intent_id().unwrap()).collect();
            let transition = transition_id_r32d2(
                NET_G2B13, CHECK_G2B13, parent, height, &ids, Some(reward_id)
            );
            BranchBlockR32I {
                parent, height, timestamp, transactions: txs,
                reward: Some((reward_id, reward, Scalar::from(42u64))),
                nonce: nonce(state, transition, timestamp, true),
            }
        }


        #[test]
        fn r32b5leg2b13_v4_capacity() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 5101;
            const NOW: u64 = 100000 + HEIGHT * 600;
            assert_eq!(crate::block::MAX_TRANSACTIONS, 64);
            assert_eq!(MAX_BLOCK_BYTES_R32LC, 8 * 1024 * 1024);

            let start = Instant::now();
            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public, _recipient_secret) = generate_keys().unwrap();
            let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner, recipient);
            let reward = payment_r32k(owner, REWARD);
            let mut state = GuardedSettlement::new(
                NET_G2B13, CHECK_G2B13, [102;32], 100000
            ).unwrap();
            let mut inputs = Vec::new();

            // Build an isolated, genuine monetary fixture using V1 validation.
            for height in 1..HEIGHT {
                let b = signed_block_g2b13(&state, height, &[], &reward);
                if height <= 5001 {
                    inputs.push(b.reward.as_ref().unwrap().0);
                }
                state.apply(b.parent, b.height, b.timestamp, NOW,
                            b.transactions, b.reward, b.nonce).unwrap();
            }
            assert_eq!(state.money.issued, (HEIGHT - 1) * REWARD);
            assert_eq!(state.money.ledger.active_count(), 5100);
            let make = |input: Id, to: HybridOwner| {
                let intent = HybridIntent::new(
                    NET_G2B13, CHECK_G2B13, vec![input],
                    vec![payment_r32k(to, REWARD)], 0
                ).unwrap();
                let context = SpendContext {
                    network: NET_G2B13, checkpoint: CHECK_G2B13,
                    transaction: intent.intent_id().unwrap(), input,
                    owner: owner.identity(),
                };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                HybridSignedTransaction::new(intent, vec![auth]).unwrap()
            };
            let mut txs = Vec::new();
            for &input in &inputs {
                assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                txs.push(make(input, recipient));
            }
            assert_eq!(txs.len(), 5001);
            println!("G2B13_SETUP_MS={}|LOGICAL_CPUS={}", start.elapsed().as_millis(),
                std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
            let baseline = state.clone();

            assert_eq!(MAX_TX_G2B8, 1000);
            assert_eq!(MAX_TX_G2B11, 2000);
            assert_eq!(MAX_BLOCK_BYTES_G2B11, 16 * 1024 * 1024);
            assert_eq!(MAX_TX_G2B13, 5000);
            assert_eq!(MAX_BLOCK_BYTES_G2B13, 40 * 1024 * 1024);
            let over = signed_block_g2b13(&state, HEIGHT, &txs, &reward);
            assert!(encode_block_g2b13(&over).is_err());
            let mut trial = state.clone();
            assert_eq!(trial.apply_g2b13(over.parent, over.height, over.timestamp, NOW,
                over.transactions, over.reward, over.nonce, 8), Err(MoneyError::InvalidContext));
            assert_eq!(trial, baseline);
            println!("G2B13_LIMIT_5001_REJECTED");

            // Separate codec boundaries from cryptographic throughput.
            let mut cap = Vec::with_capacity(MAX_BLOCK_BYTES_G2B13 + 1);
            cap.resize(MAX_BLOCK_BYTES_G2B13 - 1, 0u8);
            append_g2b13(&mut cap, &[0]).unwrap();
            assert!(append_g2b13(&mut cap, &[0]).is_err());
            cap.push(0);
            assert!(OwnedBlockR32LC::decode_g2b13(&cap).is_err());
            drop(cap);
            let old_small = signed_block_g2b13(&state, HEIGHT, &txs[..64], &reward);
            let old_wire = encode_block_g2b11(&old_small).unwrap();
            assert!(OwnedBlockR32LC::decode_g2b13(&old_wire).is_err());
            let new_wire = encode_block_g2b13(&old_small).unwrap();
            assert!(OwnedBlockR32LC::decode_g2b11(&new_wire).is_err());
            println!("G2B13_V1_V2_V3_LIMITS_PRESERVED_V4_DOMAIN_SEPARATE");

            for n in [2000usize, 3500, 5000] {
                let block = signed_block_g2b13(&state, HEIGHT, &txs[..n], &reward);
                let start = Instant::now();
                let bytes = encode_block_g2b13(&block).unwrap();
                let encode_us = start.elapsed().as_micros();
                assert!(bytes.len() <= MAX_BLOCK_BYTES_G2B13);
                if n == 5000 { assert!(bytes.len() > MAX_BLOCK_BYTES_G2B11); }
                assert!(OwnedBlockR32LC::decode_g2b8(&bytes).is_err());
                assert!(OwnedBlockR32LC::decode_g2b11(&bytes).is_err());
                if n > 2000 {
                    let mut legacy = state.clone();
                    assert_eq!(legacy.apply_g2b11(block.parent, block.height, block.timestamp, NOW,
                        block.transactions, block.reward, block.nonce, 8), Err(MoneyError::InvalidContext));
                    assert_eq!(legacy, baseline);
                }
                let start = Instant::now();
                let decoded = OwnedBlockR32LC::decode_g2b13(&bytes).unwrap();
                let decode_us = start.elapsed().as_micros();
                let b = decoded.borrowed();
                assert_eq!(b.transactions.len(), n);
                assert!(b.transactions.iter().all(|tx| tx.intent().fee() == 0));
                let mut reference = state.clone();
                let start = Instant::now();
                reference.apply_seq_g2b13(b.parent, b.height, b.timestamp, NOW,
                    b.transactions, b.reward, b.nonce).unwrap();
                let seq_us = start.elapsed().as_micros();
                assert_eq!(reference.money.height, HEIGHT);
                assert_eq!(reference.money.issued, HEIGHT * REWARD);
                assert_eq!(reference.money.ledger.active_count(), HEIGHT as usize);
                for (i, input) in inputs.iter().enumerate() {
                    assert_eq!(reference.money.ledger.contains(input), i >= n);
                }
                for tx in b.transactions {
                    assert!(reference.money.ledger.contains(&tx.intent().output_records().unwrap()[0].id));
                }
                let mut times = Vec::new();
                for _ in 0..3 {
                    let mut trial = state.clone();
                    let start = Instant::now();
                    assert!(trial.apply_g2b13(b.parent, b.height, b.timestamp, NOW,
                        b.transactions, b.reward, b.nonce, 8).unwrap());
                    times.push(start.elapsed().as_micros());
                    assert_eq!(trial, reference);
                    assert_eq!(state, baseline);
                }
                times.sort_unstable();
                println!("G2B13|TX={}|BYTES={}|ENCODE_US={}|DECODE_US={}|SEQ_US={}|WORKERS=8|PAR_MIN_US={}|PAR_MEDIAN_US={}|PAR_MAX_US={}",
                    n, bytes.len(), encode_us, decode_us, seq_us, times[0], times[1], times[2]);

                if n == 5000 {
                    let mut malformed = bytes.clone();
                    let offset = MAGIC_G2B13.len() + 32 + 24;
                    malformed[offset..offset+4].copy_from_slice(&5001u32.to_be_bytes());
                    assert!(OwnedBlockR32LC::decode_g2b13(&malformed).is_err());
                    assert!(OwnedBlockR32LC::decode_g2b13(&bytes[..bytes.len()-1]).is_err());
                    drop(malformed);
                    // Separate V4 disk format with bounded decoding and checksum.
                    let dir = TempStoreR32LD::new();
                    let path = dir.0.join("v4-5000.nvb");
                    let start = Instant::now();
                    let saved = save_new_block_g2b13(&path, &state, &b, NOW).unwrap();
                    let save_us = start.elapsed().as_micros();
                    assert_eq!(saved, reference);
                    let start = Instant::now();
                    let (_, restored) = load_block_g2b13(&path, &state, NOW).unwrap();
                    let load_us = start.elapsed().as_micros();
                    assert_eq!(restored, reference);
                    let mut raw = std::fs::read(&path).unwrap();
                    assert!(unpack_g2b9(&raw).is_err());
                    assert!(unpack_g2b11(&raw).is_err());
                    let disk_bytes = raw.len();
                    let mid = raw.len()/2;
                    raw[mid] ^= 1;
                    assert!(matches!(unpack_g2b13(&raw), Err(StoreErrorR32LD::Integrity)));
                    assert!(unpack_g2b13(&raw[..raw.len()-1]).is_err());
                    let corrupt = dir.0.join("corrupt.nvb");
                    write_new_r32leg2a(&corrupt, &raw);
                    assert!(matches!(load_block_g2b13(&corrupt, &state, NOW), Err(StoreErrorR32LD::Integrity)));
                    assert_eq!(state, baseline);
                    println!("G2B13_DISK_BYTES={}|SAVE_US={}|LOAD_US={}", disk_bytes, save_us, load_us);
                    println!("G2B13_V4_STORAGE_CORRUPTION_REJECTED");
                }
            }

            // Exercise both signature components through the new V4 path.
            for quantum in [false, true] {
                let mut wire = txs[1].canonical_bytes().unwrap();
                let at = wire.len() - 3309 - (if quantum { 0 } else { 64 });
                wire[at] ^= 1;
                let forged = HybridSignedTransaction::decode_canonical_r32lb(&wire).unwrap();
                let good = HybridSignedTransaction::decode_canonical_r32lb(
                    &txs[0].canonical_bytes().unwrap()).unwrap();
                let pair = vec![good, forged];
                let bad = signed_block_g2b13(&state, HEIGHT, &pair, &reward);
                let mut trial = state.clone();
                assert_eq!(trial.apply_fast_g2b13(bad.parent, bad.height, bad.timestamp, NOW,
                    bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
                assert_eq!(trial, baseline);
                assert_eq!(trial.apply_g2b13(bad.parent, bad.height, bad.timestamp, NOW,
                    bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
                assert_eq!(trial, baseline);
            }
            println!("G2B13_BOTH_SIGNATURES_REQUIRED");

            // At maximum capacity, try a distinct valid second spend of the
            // first input at the opposite end of the parallel batch.
            txs.truncate(4999);
            txs.push(make(inputs[0], owner));
            assert_ne!(txs[0].intent().intent_id().unwrap(), txs[4999].intent().intent_id().unwrap());
            let bad = signed_block_g2b13(&state, HEIGHT, &txs, &reward);
            let mut trial = state.clone();
            assert_eq!(trial.apply_fast_g2b13(bad.parent, bad.height, bad.timestamp, NOW,
                bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
            assert_eq!(trial, baseline);
            assert_eq!(trial.apply_g2b13(bad.parent, bad.height, bad.timestamp, NOW,
                bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
            assert_eq!(trial, baseline);
            println!("G2B13_5000_DOUBLE_SPEND_ATOMIC_REJECTED");
            println!("G2B13_5000_FULL_STATE_EQUIVALENCE_OK");
        }

        fn anchor_g2b14() -> GuardedSettlement {
            GuardedSettlement::new(NET_G2B13, CHECK_G2B13, [102;32], 100000).unwrap()
        }

        fn reference_g2b14(state: &GuardedSettlement) -> TrustedRecoveryR32LEG1 {
            let mut selector = BranchSelectorR32I::new(
                NET_G2B13, CHECK_G2B13, [102;32], 100000
            ).unwrap();
            selector.active = state.clone();
            TrustedRecoveryR32LEG1::capture(&selector)
        }

        // A test-only, canonically ordered fingerprint of the monetary state.
        // It is not a production checkpoint or an external trust anchor.
        fn monetary_fingerprint_g2b14(state: &GuardedSettlement) -> Id {
            let mut h = sha2::Sha256::new();
            h.update(b"NOVBIT/G2B14/TEST/MONETARY/STATE/V1");
            let money = &state.money;
            h.update(money.ledger.network);
            h.update(money.ledger.checkpoint);
            h.update(money.continuity.tip);
            h.update(money.continuity.height.to_be_bytes());
            h.update(money.height.to_be_bytes());
            h.update(money.issued.to_be_bytes());
            h.update((money.ledger.active.len() as u64).to_be_bytes());
            for (id, (owner, commitment)) in &money.ledger.active {
                h.update(id);
                h.update(owner.identity());
                h.update(commitment);
            }
            h.update((money.ledger.known.len() as u64).to_be_bytes());
            for id in &money.ledger.known { h.update(id); }
            h.update((money.maturity.created.len() as u64).to_be_bytes());
            for (id, height) in &money.maturity.created {
                h.update(id);
                h.update(height.to_be_bytes());
            }
            h.update((money.maturity.known.len() as u64).to_be_bytes());
            for id in &money.maturity.known { h.update(id); }
            h.update(state.work_tip);
            h.update(state.cumulative_work.to_be_bytes());
            h.finalize().into()
        }

        fn publication_g2b14(reference: &TrustedRecoveryR32LEG1, fingerprint: Id) -> Vec<u8> {
            let mut bytes = b"NOVBIT/HYBRID/ACTIVE/G2B14/V4".to_vec();
            bytes.extend_from_slice(&encode_reference_r32leg2a(reference));
            bytes.extend_from_slice(&fingerprint);
            let checksum = digest_g2b13(&bytes);
            bytes.extend_from_slice(&checksum);
            bytes
        }

        #[test]
        fn r32b5leg2b14_storage_worker() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            let mode = match std::env::var("NOVBIT_G2B14_MODE") {
                Ok(value) => value,
                Err(_) => return,
            };
            let root = std::path::PathBuf::from(
                std::env::var_os("NOVBIT_G2B14_ROOT").unwrap()
            );
            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 5101;
            const NOW: u64 = 100000 + (HEIGHT + 1) * 600;

            let publication = root.join("active-v4.nvm");
            let final_path = root.join("block-v4-5101.nvb");
            let reference_path = root.join("trusted.test");

            if mode == "write" {
                let (public, secret) = generate_keys().unwrap();
                let owner = HybridOwner::from_public_key(&public).unwrap();
                let (recipient_public, _) = generate_keys().unwrap();
                let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
                assert_ne!(owner, recipient);
                let reward = payment_r32k(owner, REWARD);
                let mut state = anchor_g2b14();
                let mut inputs = Vec::new();

                let start = Instant::now();
                for height in 1..HEIGHT {
                    let b = signed_block_g2b13(&state, height, &[], &reward);
                    if height <= 5000 {
                        inputs.push(b.reward.as_ref().unwrap().0);
                    }
                    let path = root.join(format!("block-v1-{}.nvb", height));
                    state = save_new_block_r32ld(&path, &state, &b, NOW).unwrap();
                }
                println!("G2B14_V1_PREFIX_SAVE_MS={}", start.elapsed().as_millis());

                assert_eq!(state.money.height, 5100);
                assert_eq!(state.money.issued, 5100 * REWARD);
                let make = |input: Id, to: HybridOwner| {
                    let intent = HybridIntent::new(
                        NET_G2B13, CHECK_G2B13, vec![input],
                        vec![payment_r32k(to, REWARD)], 0
                    ).unwrap();
                    let context = SpendContext {
                        network: NET_G2B13, checkpoint: CHECK_G2B13,
                        transaction: intent.intent_id().unwrap(), input,
                        owner: owner.identity(),
                    };
                    let auth = authorize_spend(&context, &public, &secret).unwrap();
                    HybridSignedTransaction::new(intent, vec![auth]).unwrap()
                };

                let mut txs = Vec::new();
                for &input in &inputs {
                    assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                    txs.push(make(input, recipient));
                }
                assert_eq!(txs.len(), 5000);
                let conflict = make(inputs[0], owner);
                assert_ne!(conflict.intent().intent_id().unwrap(),
                           txs[0].intent().intent_id().unwrap());

                // Prove the alternative spend is valid before committing the block.
                let alt_block = signed_block_g2b13(
                    &state, HEIGHT, std::slice::from_ref(&conflict), &reward
                );
                let mut alt = state.clone();
                alt.apply_g2b13(alt_block.parent, alt_block.height, alt_block.timestamp, NOW,
                               alt_block.transactions, alt_block.reward, alt_block.nonce, 8).unwrap();

                let block = signed_block_g2b13(&state, HEIGHT, &txs, &reward);
                let reward_id = block.reward.as_ref().unwrap().0;

                let start = Instant::now();
                let saved = save_new_block_g2b13(&final_path, &state, &block, NOW).unwrap();
                let save_us = start.elapsed().as_micros();
                assert_eq!(saved.money.height, HEIGHT);
                assert_eq!(saved.money.issued, HEIGHT * REWARD);
                assert_eq!(saved.money.ledger.active_count(), 5101);

                let original = std::fs::read(&final_path).unwrap();
                assert!(unpack_r32ld(&original).is_err());
                assert!(unpack_g2b9(&original).is_err());
                assert!(unpack_g2b11(&original).is_err());
                assert!(original.len() > MAX_FILE_G2B11);
                assert!(matches!(
                    save_new_block_g2b13(&final_path, &state, &block, NOW),
                    Err(StoreErrorR32LD::Exists)
                ));
                assert_eq!(std::fs::read(&final_path).unwrap(), original);
                println!("G2B14_DISK_BYTES={}|SAVE_US={}", original.len(), save_us);

                // Create a corrupted copy, not a modification of the committed file.
                let mut corrupt = original.clone();
                let mid = corrupt.len()/2;
                corrupt[mid] ^= 1;
                write_new_r32leg2a(&root.join("corrupted-v4.test"), &corrupt);
                assert!(matches!(unpack_g2b13(&corrupt), Err(StoreErrorR32LD::Integrity)));
                assert!(unpack_g2b13(&original[..original.len()-1]).is_err());
                drop(corrupt);

                // Tamper with the first quantum signature and recompute the
                // unkeyed storage checksum: the consensus must still reject it.
                let mut forged = original.clone();
                let block_start = MAGIC_G2B13_STORE.len() + 8;
                let len_offset = block_start + MAGIC_G2B13.len() + 32 + 24 + 4;
                let tx_len = u32::from_be_bytes(forged[len_offset..len_offset+4].try_into().unwrap()) as usize;
                let sig_offset = len_offset + 4 + tx_len - 3309;
                forged[sig_offset] ^= 1;
                let checksum_at = forged.len() - 32;
                let checksum = digest_g2b13(&forged[..checksum_at]);
                forged[checksum_at..].copy_from_slice(&checksum);
                assert!(unpack_g2b13(&forged).is_ok());
                write_new_r32leg2a(&root.join("forged-v4.test"), &forged);
                drop(forged);
                drop(original);

                let mut ids = Vec::new();
                for input in &inputs {
                    assert!(!saved.money.ledger.contains(input));
                    assert!(saved.money.ledger.known.contains(input));
                    ids.extend_from_slice(input);
                }
                for tx in &txs {
                    let record = tx.intent().output_records().unwrap()[0].id;
                    assert!(saved.money.ledger.contains(&record));
                    ids.extend_from_slice(&record);
                }
                ids.extend_from_slice(&reward_id);
                write_new_r32leg2a(&root.join("ids.test"), &ids);
                write_new_r32leg2a(&root.join("conflict.test"), &conflict.canonical_bytes().unwrap());

                // Test-only trust transfer. This is not a trusted production key store.
                let reference = reference_g2b14(&saved);
                write_new_r32leg2a(&reference_path, &encode_reference_r32leg2a(&reference));
                let fingerprint = monetary_fingerprint_g2b14(&saved);
                write_new_r32leg2a(&root.join("monetary.test"), &fingerprint);
                let pending = root.join("active-v4.pending");
                write_new_r32leg2a(&pending, &publication_g2b14(&reference, fingerprint));
                std::fs::hard_link(&pending, &publication).unwrap();
                std::fs::remove_file(&pending).unwrap();

                write_new_r32leg2a(&root.join("writer.pid"),
                                   std::process::id().to_string().as_bytes());
                write_new_r32leg2a(&root.join("g2b14.ready"), b"G2B14 PUBLISHED");
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            } else if mode == "read" {
                let writer = std::fs::read_to_string(root.join("writer.pid"))
                    .unwrap().parse::<u32>().unwrap();
                assert_ne!(writer, std::process::id());
                let reference = decode_reference_r32leg2a(&std::fs::read(&reference_path).unwrap());
                assert_eq!(reference.network, NET_G2B13);
                assert_eq!(reference.checkpoint, CHECK_G2B13);
                assert_eq!(reference.height, HEIGHT);
                let fingerprint: Id = std::fs::read(root.join("monetary.test")).unwrap().try_into().unwrap();
                assert_eq!(std::fs::read(&publication).unwrap(), publication_g2b14(&reference, fingerprint));

                let start = Instant::now();
                let mut state = anchor_g2b14();
                for height in 1..HEIGHT {
                    let path = root.join(format!("block-v1-{}.nvb", height));
                    let (_, next) = load_block_r32ld(&path, &state, NOW).unwrap();
                    state = next;
                }
                println!("G2B14_V1_PREFIX_REPLAY_MS={}", start.elapsed().as_millis());
                assert_eq!(state.money.height, 5100);
                let before = state.clone();
                assert!(matches!(
                    load_block_g2b13(&root.join("corrupted-v4.test"), &state, NOW),
                    Err(StoreErrorR32LD::Integrity)
                ));
                assert!(matches!(
                    load_block_g2b13(&root.join("missing-v4.test"), &state, NOW),
                    Err(StoreErrorR32LD::Io)
                ));
                assert_eq!(state, before);

                assert!(matches!(load_block_g2b13(&root.join("forged-v4.test"), &state, NOW),
                    Err(StoreErrorR32LD::Consensus)));
                assert_eq!(state, before);
                println!("G2B14_FORGED_SIGNATURE_WITH_VALID_CHECKSUM_REJECTED");

                let start = Instant::now();
                let (decoded, mut restored) = load_block_g2b13(&final_path, &state, NOW).unwrap();
                println!("G2B14_V4_LOAD_US={}", start.elapsed().as_micros());
                assert_eq!(reference_g2b14(&restored), reference);
                assert_eq!(monetary_fingerprint_g2b14(&restored), fingerprint);
                println!("G2B14_MONETARY_STATE_FINGERPRINT_OK");
                assert_eq!(restored.money.height, HEIGHT);
                assert_eq!(restored.money.issued, HEIGHT * REWARD);
                assert_eq!(restored.money.ledger.active_count(), 5101);
                assert_eq!(decoded.transactions.len(), 5000);

                let raw = std::fs::read(root.join("ids.test")).unwrap();
                assert_eq!(raw.len(), 10001 * 32);
                let ids: Vec<Id> = raw.chunks_exact(32).map(|p| p.try_into().unwrap()).collect();
                for (i, tx) in decoded.transactions.iter().enumerate() {
                    assert_eq!(tx.intent().fee(), 0);
                    assert_eq!(tx.intent().inputs(), &[ids[i]]);
                    assert!(!restored.money.ledger.contains(&ids[i]));
                    assert!(restored.money.ledger.known.contains(&ids[i]));
                    assert_eq!(tx.intent().output_records().unwrap()[0].id, ids[i+5000]);
                    assert!(restored.money.ledger.contains(&ids[i+5000]));
                }
                assert!(restored.money.ledger.contains(&ids[10000]));
                assert!(restored.money.maturity.verify_spend(&ids[10000], HEIGHT+99).is_err());
                assert!(restored.money.maturity.verify_spend(&ids[10000], HEIGHT+100).is_ok());

                let conflict = HybridSignedTransaction::decode_canonical_r32lb(
                    &std::fs::read(root.join("conflict.test")).unwrap()
                ).unwrap();
                assert_eq!(conflict.intent().inputs(), &[ids[0]]);
                assert_eq!(conflict.intent().fee(), 0);
                assert_ne!(conflict.intent().intent_id().unwrap(),
                           decoded.transactions[0].intent().intent_id().unwrap());

                let reward = payment_r32k(HybridOwner::from_identity([7;32]).unwrap(), REWARD);
                let before = restored.clone();
                for tx in [&decoded.transactions[0], &decoded.transactions[4999], &conflict] {
                    let b = signed_block_g2b13(
                        &restored, HEIGHT+1, std::slice::from_ref(tx), &reward
                    );
                    assert_eq!(restored.apply_g2b13(b.parent, b.height, b.timestamp, NOW,
                               b.transactions, b.reward, b.nonce, 8), Err(MoneyError::InvalidAuthorization));
                    assert_eq!(restored, before);
                }
                write_new_r32leg2a(&root.join("g2b14.ok"), b"G2B14 RECOVERED");
                println!("G2B14_5000_RESTORED_REPLAY_CONFLICT_CORRUPTION_REJECTED");
            } else {
                panic!("Invalid G2B14 mode");
            }
        }

        #[test]
        fn r32b5leg2b14_storage_crash_recovery() {
            use std::process::Command;
            use std::time::{Duration, Instant};
            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let executable = std::env::current_exe().unwrap();
            let launch = |mode: &str| {
                Command::new(&executable)
                    .arg("r32b5leg2b14_storage_worker")
                    .arg("--nocapture")
                    .arg("--test-threads=1")
                    .env("NOVBIT_G2B14_MODE", mode)
                    .env("NOVBIT_G2B14_ROOT", root)
                    .spawn().unwrap()
            };
            let mut writer = launch("write");
            let deadline = Instant::now() + Duration::from_secs(1200);
            let mut ready = false;
            while Instant::now() < deadline {
                if std::fs::read(root.join("g2b14.ready")).ok().as_deref()
                    == Some(b"G2B14 PUBLISHED".as_slice()) {
                    ready = true;
                    break;
                }
                if writer.try_wait().unwrap().is_some() { break; }
                std::thread::sleep(Duration::from_millis(100));
            }
            let running = writer.try_wait().unwrap().is_none();
            if running { writer.kill().unwrap(); }
            let status = writer.wait().unwrap();
            assert!(ready && running && !status.success(), "Writer stopped before publication");

            let mut reader = launch("read");
            let deadline = Instant::now() + Duration::from_secs(1200);
            let status = loop {
                if let Some(status) = reader.try_wait().unwrap() { break status; }
                if Instant::now() >= deadline {
                    reader.kill().unwrap();
                    reader.wait().unwrap();
                    panic!("Reader timeout");
                }
                std::thread::sleep(Duration::from_millis(100));
            };
            assert!(status.success());
            assert_eq!(std::fs::read(root.join("g2b14.ok")).unwrap(), b"G2B14 RECOVERED");
        }

        // G2B15 experimental V5, test-only. Legacy V1, V2, V3 and V4 are unchanged.
        const MAX_TX_G2B15: usize = 10000;
        const MAX_BLOCK_BYTES_G2B15: usize = 80 * 1024 * 1024;
        const MAX_FILE_G2B15: usize = MAX_BLOCK_BYTES_G2B15 + 128;
        const MAGIC_G2B15: &[u8] = b"NOVBIT/HYBRID/BLOCK/R32LC/V5";
        const NET_G2B15: Id = [103;32];
        const CHECK_G2B15: Id = [104;32];

        fn append_g2b15(bytes: &mut Vec<u8>, data: &[u8]) -> Result<(), MoneyError> {
            let size = bytes.len().checked_add(data.len()).ok_or(MoneyError::InvalidContext)?;
            if size > MAX_BLOCK_BYTES_G2B15 { return Err(MoneyError::InvalidContext); }
            bytes.extend_from_slice(data);
            Ok(())
        }

        impl HybridSettlementR32 {
            fn settle_seq_g2b15(
                &mut self,
                parent: Id,
                height: u64,
                transactions: &[HybridSignedTransaction],
                reward_output: Option<(Id, &HybridPaymentOutput, Scalar)>,
            ) -> Result<(), MoneyError> {

                self.continuity.verify_parent(parent, height)?;
                if self.continuity.height != self.height {
                    return Err(MoneyError::InvalidContext);
                }

                let next_height = self.height
                    .checked_add(1)
                    .ok_or(MoneyError::InvalidContext)?;

                if height != next_height {
                    return Err(MoneyError::InvalidContext);
                }

                if transactions.len() > MAX_TX_G2B15 {
                    return Err(MoneyError::InvalidContext);
                }

                if self.issued != crate::money::supply_at(self.height) {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut candidate = self.clone();
                let mut fees = 0u64;

                for tx in transactions {
                    for id in tx.intent().inputs() {
                        candidate.maturity.verify_spend(id, height)?;
                    }

                    candidate.ledger.apply(tx)?;

                    fees = fees.checked_add(tx.intent().fee())
                        .ok_or(MoneyError::InvalidFee)?;

                    if fees > self.issued {
                        return Err(MoneyError::InvalidFee);
                    }

                    for id in tx.intent().inputs() {
                        candidate.maturity.consume(id, height)?;
                    }
                }

                let allowed = crate::money::allowed_coinbase(
                    height, fees
                ).map_err(|_| MoneyError::InvalidContext)?;

                match reward_output {
                    Some((id, output, blind)) => {
                        if id == [0; 32] || allowed == 0 {
                            return Err(MoneyError::InvalidOutput);
                        }

                        if candidate.ledger.known.contains(&id) {
                            return Err(MoneyError::KnownOutput);
                        }

                        verify_hybrid_proofs(output)?;

                        let descriptor = output.descriptor();

                        verify_reward_id_r32(
                            id,
                            self.ledger.network,
                            parent,
                            height,
                            &descriptor,
                        )?;

                        verify_reward_commitment_r32(
                            height,
                            fees,
                            descriptor.commitment(),
                            blind,
                        )?;

                        candidate.maturity.register(id, height)?;

                        candidate.ledger.known.insert(id);

                        candidate.ledger.active.insert(
                            id,
                            (
                                descriptor.owner(),
                                descriptor.commitment(),
                            ),
                        );
                    }

                    None => {
                        if allowed != 0 {
                            return Err(MoneyError::InvalidOutput);
                        }
                    }
                }

                let next_issued = self.issued
                    .checked_add(crate::money::reward(height))
                    .ok_or(MoneyError::ConservationFailed)?;

                if next_issued > MAX_SUPPLY
                    || next_issued != crate::money::supply_at(height)
                {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut ids = Vec::with_capacity(transactions.len());
                for tx in transactions {
                    ids.push(tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)?);
                }
                let transition = transition_id_r32d2(
                    self.ledger.network, self.ledger.checkpoint, parent, height,
                    &ids, reward_output.map(|(id, _, _)| id),
                );
                candidate.continuity.advance(parent, height, transition)?;
                candidate.height = height;
                candidate.issued = next_issued;

                *self = candidate;

                Ok(())
            }
        }

        impl GuardedSettlement {
            fn apply_seq_g2b15(&mut self, parent: Id, height: u64, timestamp: u64, now: u64,
                txs: &[HybridSignedTransaction], reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
                nonce: u64) -> Result<(), MoneyError> {
                self.money.continuity.verify_parent(parent, height)?;
                if now == 0 || txs.len() > MAX_TX_G2B15 { return Err(MoneyError::InvalidContext); }
                // Also enforce the V5 byte cap when called with in-memory objects.
                drop(encode_block_g2b15(&BranchBlockR32I {
                    parent, height, timestamp, nonce, transactions: txs, reward,
                })?);
                let bits = self.next_bits();
                let mut candidate = self.clone();
                candidate.difficulty.accept(height, timestamp, bits, now).map_err(|_| MoneyError::InvalidContext)?;
                let ids = txs.iter().map(|tx| tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
                let transition = transition_id_r32d2(self.money.ledger.network, self.money.ledger.checkpoint,
                    parent, height, &ids, reward.as_ref().map(|r| r.0));
                let hash = work_hash(self.work_tip, transition, timestamp, bits, nonce);
                if !crate::difficulty::valid_legacy_work(&hash, bits) { return Err(MoneyError::InvalidContext); }
                candidate.money.settle_seq_g2b15(parent, height, txs, reward)?;
                let block_work = crate::difficulty::expected_work(bits)
                    .map_err(|_| MoneyError::InvalidContext)?;

                candidate.cumulative_work = candidate.cumulative_work
                    .checked_add(block_work)
                    .ok_or(MoneyError::InvalidContext)?;

                candidate.work_tip = hash;
                *self = candidate;
                Ok(())
            }
        }

        fn encode_block_g2b15(
            block: &BranchBlockR32I<'_>,
        ) -> Result<Vec<u8>, MoneyError> {
            if block.parent == [0;32]
                || block.height == 0
                || block.timestamp == 0
                || block.transactions.len() > MAX_TX_G2B15
            {
                return Err(MoneyError::InvalidContext);
            }

            let mut bytes = MAGIC_G2B15.to_vec();

            append_g2b15(&mut bytes, &block.parent)?;
            append_g2b15(&mut bytes, &block.height.to_be_bytes())?;
            append_g2b15(&mut bytes, &block.timestamp.to_be_bytes())?;
            append_g2b15(&mut bytes, &block.nonce.to_be_bytes())?;

            let count = u32::try_from(block.transactions.len())
                .map_err(|_| MoneyError::InvalidContext)?;

            append_g2b15(&mut bytes, &count.to_be_bytes())?;

            for tx in block.transactions {
                let encoded = tx.canonical_bytes()
                    .map_err(|_| MoneyError::InvalidAuthorization)?;

                if encoded.is_empty()
                    || encoded.len() > MAX_TX_BYTES_R32LC
                {
                    return Err(MoneyError::InvalidContext);
                }

                let length = u32::try_from(encoded.len())
                    .map_err(|_| MoneyError::InvalidContext)?;

                append_g2b15(&mut bytes, &length.to_be_bytes())?;
                append_g2b15(&mut bytes, &encoded)?;
            }

            match &block.reward {
                None => {
                    append_g2b15(&mut bytes, &[0])?;
                }
                Some((id, output, blind)) => {
                    if *id == [0;32] {
                        return Err(MoneyError::InvalidOutput);
                    }

                    append_g2b15(&mut bytes, &[1])?;
                    append_g2b15(&mut bytes, id)?;

                    let descriptor = output.descriptor().encode();

                    append_g2b15(&mut bytes, &descriptor)?;
                    append_g2b15(&mut bytes, output.lower_proof())?;
                    append_g2b15(&mut bytes, output.upper_proof())?;
                    append_g2b15(&mut bytes, &blind.to_bytes())?;
                }
            }

            Ok(bytes)
        }

        impl OwnedBlockR32LC {
            fn decode_g2b15(bytes: &[u8]) -> Result<Self, MoneyError> {
                if bytes.len() > MAX_BLOCK_BYTES_G2B15 {
                    return Err(MoneyError::InvalidContext);
                }

                let mut cursor = 0usize;

                if take_r32lc(
                    bytes, &mut cursor, MAGIC_G2B15.len()
                )? != MAGIC_G2B15 {
                    return Err(MoneyError::InvalidContext);
                }

                let parent = array_r32lc::<32>(bytes, &mut cursor)?;

                let height = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let timestamp = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let nonce = u64::from_be_bytes(
                    array_r32lc::<8>(bytes, &mut cursor)?
                );

                let count = u32::from_be_bytes(
                    array_r32lc::<4>(bytes, &mut cursor)?
                ) as usize;

                if parent == [0;32]
                    || height == 0
                    || timestamp == 0
                    || count > MAX_TX_G2B15
                {
                    return Err(MoneyError::InvalidContext);
                }

                let mut transactions = Vec::with_capacity(count);

                for _ in 0..count {
                    let length = u32::from_be_bytes(
                        array_r32lc::<4>(bytes, &mut cursor)?
                    ) as usize;

                    if length == 0 || length > MAX_TX_BYTES_R32LC {
                        return Err(MoneyError::InvalidContext);
                    }

                    let tx = HybridSignedTransaction::
                        decode_canonical_r32lb(
                            take_r32lc(bytes, &mut cursor, length)?
                        ).map_err(
                            |_| MoneyError::InvalidAuthorization
                        )?;

                    transactions.push(tx);
                }

                let flag = array_r32lc::<1>(bytes, &mut cursor)?[0];

                let reward = match flag {
                    0 => None,
                    1 => {
                        let id = array_r32lc::<32>(
                            bytes, &mut cursor
                        )?;

                        if id == [0;32] {
                            return Err(MoneyError::InvalidOutput);
                        }

                        let descriptor =
                            crate::hybrid_output_r16::CommittedOutput::decode(
                                take_r32lc(
                                    bytes, &mut cursor,
                                    crate::hybrid_output_r16::OUTPUT_ENCODED_SIZE
                                )?
                            ).map_err(|_| MoneyError::InvalidOutput)?;

                        let lower = take_r32lc(
                            bytes, &mut cursor, 672
                        )?.to_vec();

                        let upper = take_r32lc(
                            bytes, &mut cursor, 672
                        )?.to_vec();

                        let blind = Option::<Scalar>::from(
                            Scalar::from_canonical_bytes(
                                array_r32lc::<32>(bytes, &mut cursor)?
                            )
                        ).ok_or(MoneyError::InvalidContext)?;

                        let output = HybridPaymentOutput::new(
                            descriptor, lower, upper
                        ).map_err(|_| MoneyError::InvalidOutput)?;

                        Some((id, output, blind))
                    }
                    _ => return Err(MoneyError::InvalidContext),
                };

                if cursor != bytes.len() {
                    return Err(MoneyError::InvalidContext);
                }

                let value = Self {
                    parent, height, timestamp,
                    transactions, reward, nonce,
                };

                if encode_block_g2b15(&value.borrowed())?
                    .as_slice() != bytes
                {
                    return Err(MoneyError::InvalidContext);
                }

                Ok(value)
            }
        }

        fn prepare_batch_g2b15(
            snapshot: &HybridMoneyLedger,
            txs: &[HybridSignedTransaction],
            workers: usize,
        ) -> Result<Vec<PreparedG2B10>, MoneyError> {
            if txs.len() > MAX_TX_G2B15 || workers == 0 || workers > 8 {
                return Err(MoneyError::InvalidContext);
            }
            if txs.is_empty() || workers == 1 {
                return txs.iter().map(|tx| prepare_tx_g2b10(snapshot, tx)).collect();
            }
            let chunk_size = (txs.len() + workers - 1) / workers;
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for chunk in txs.chunks(chunk_size) {
                    handles.push(scope.spawn(move || {
                        chunk.iter().map(|tx| prepare_tx_g2b10(snapshot, tx))
                            .collect::<Result<Vec<_>, MoneyError>>()
                    }));
                }
                let mut prepared = Vec::with_capacity(txs.len());
                // Join in canonical transaction order, not completion order.
                for handle in handles {
                    prepared.extend(handle.join().expect("G2B10 worker panicked")?);
                }
                Ok(prepared)
            })
        }

        impl HybridSettlementR32 {
            fn settle_g2b15(
                &mut self,
                parent: Id,
                height: u64,
                transactions: &[HybridSignedTransaction],
                reward_output: Option<(Id, &HybridPaymentOutput, Scalar)>,
                workers: usize,
            ) -> Result<(), MoneyError> {

                self.continuity.verify_parent(parent, height)?;
                if self.continuity.height != self.height {
                    return Err(MoneyError::InvalidContext);
                }

                let next_height = self.height
                    .checked_add(1)
                    .ok_or(MoneyError::InvalidContext)?;

                if height != next_height {
                    return Err(MoneyError::InvalidContext);
                }

                if transactions.len() > MAX_TX_G2B15 {
                    return Err(MoneyError::InvalidContext);
                }

                if self.issued != crate::money::supply_at(self.height) {
                    return Err(MoneyError::ConservationFailed);
                }

                let prepared = prepare_batch_g2b15(&self.ledger, transactions, workers)?;
                let mut candidate = self.clone();
                let mut fees = 0u64;

                for (tx, checked) in transactions.iter().zip(prepared) {
                    for id in tx.intent().inputs() {
                        candidate.maturity.verify_spend(id, height)?;
                    }

                    commit_tx_g2b10(&mut candidate.ledger, checked)?;

                    fees = fees.checked_add(tx.intent().fee())
                        .ok_or(MoneyError::InvalidFee)?;

                    if fees > self.issued {
                        return Err(MoneyError::InvalidFee);
                    }

                    for id in tx.intent().inputs() {
                        candidate.maturity.consume(id, height)?;
                    }
                }

                let allowed = crate::money::allowed_coinbase(
                    height, fees
                ).map_err(|_| MoneyError::InvalidContext)?;

                match reward_output {
                    Some((id, output, blind)) => {
                        if id == [0; 32] || allowed == 0 {
                            return Err(MoneyError::InvalidOutput);
                        }

                        if candidate.ledger.known.contains(&id) {
                            return Err(MoneyError::KnownOutput);
                        }

                        verify_hybrid_proofs(output)?;

                        let descriptor = output.descriptor();

                        verify_reward_id_r32(
                            id,
                            self.ledger.network,
                            parent,
                            height,
                            &descriptor,
                        )?;

                        verify_reward_commitment_r32(
                            height,
                            fees,
                            descriptor.commitment(),
                            blind,
                        )?;

                        candidate.maturity.register(id, height)?;

                        candidate.ledger.known.insert(id);

                        candidate.ledger.active.insert(
                            id,
                            (
                                descriptor.owner(),
                                descriptor.commitment(),
                            ),
                        );
                    }

                    None => {
                        if allowed != 0 {
                            return Err(MoneyError::InvalidOutput);
                        }
                    }
                }

                let next_issued = self.issued
                    .checked_add(crate::money::reward(height))
                    .ok_or(MoneyError::ConservationFailed)?;

                if next_issued > MAX_SUPPLY
                    || next_issued != crate::money::supply_at(height)
                {
                    return Err(MoneyError::ConservationFailed);
                }

                let mut ids = Vec::with_capacity(transactions.len());
                for tx in transactions {
                    ids.push(tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)?);
                }
                let transition = transition_id_r32d2(
                    self.ledger.network, self.ledger.checkpoint, parent, height,
                    &ids, reward_output.map(|(id, _, _)| id),
                );
                candidate.continuity.advance(parent, height, transition)?;
                candidate.height = height;
                candidate.issued = next_issued;

                *self = candidate;

                Ok(())
            }
        }

        impl GuardedSettlement {
            fn apply_fast_g2b15(&mut self, parent: Id, height: u64, timestamp: u64, now: u64,
                txs: &[HybridSignedTransaction], reward: Option<(Id, &HybridPaymentOutput, Scalar)>,
                nonce: u64, workers: usize) -> Result<(), MoneyError> {
                self.money.continuity.verify_parent(parent, height)?;
                if now == 0 || txs.len() > MAX_TX_G2B15 { return Err(MoneyError::InvalidContext); }
                // Also enforce the V5 byte cap when called with in-memory objects.
                drop(encode_block_g2b15(&BranchBlockR32I {
                    parent, height, timestamp, nonce, transactions: txs, reward,
                })?);
                let bits = self.next_bits();
                let mut candidate = self.clone();
                candidate.difficulty.accept(height, timestamp, bits, now).map_err(|_| MoneyError::InvalidContext)?;
                let ids = txs.iter().map(|tx| tx.intent().intent_id().map_err(|_| MoneyError::InvalidContext)).collect::<Result<Vec<_>, _>>()?;
                let transition = transition_id_r32d2(self.money.ledger.network, self.money.ledger.checkpoint,
                    parent, height, &ids, reward.as_ref().map(|r| r.0));
                let hash = work_hash(self.work_tip, transition, timestamp, bits, nonce);
                if !crate::difficulty::valid_legacy_work(&hash, bits) { return Err(MoneyError::InvalidContext); }
                candidate.money.settle_g2b15(parent, height, txs, reward, workers)?;
                let block_work = crate::difficulty::expected_work(bits)
                    .map_err(|_| MoneyError::InvalidContext)?;

                candidate.cumulative_work = candidate.cumulative_work
                    .checked_add(block_work)
                    .ok_or(MoneyError::InvalidContext)?;

                candidate.work_tip = hash;
                *self = candidate;
                Ok(())
            }
        }

        impl GuardedSettlement {
            // If an input depends on an earlier transaction in this block (or
            // prevalidation fails), fall back to the matching V5 sequential
            // validator. Fast path is atomic and never mutates self on failure.
            fn apply_g2b15(&mut self, parent: Id, height: u64, timestamp: u64,
                now: u64, txs: &[HybridSignedTransaction],
                reward: Option<(Id, &HybridPaymentOutput, Scalar)>, nonce: u64,
                workers: usize) -> Result<bool, MoneyError> {
                if workers == 0 || workers > 8 { return Err(MoneyError::InvalidContext); }
                match self.apply_fast_g2b15(parent, height, timestamp, now, txs, reward, nonce, workers) {
                    Ok(()) => Ok(true),
                    Err(_) => {
                        self.apply_seq_g2b15(parent, height, timestamp, now, txs, reward, nonce)?;
                        Ok(false)
                    }
                }
            }
        }

        // Test-only V5 persistence. The old V1 storage remains untouched.
        const MAGIC_G2B15_STORE: &[u8] = b"NOVBIT/HYBRID/STORE/R32LD/V5";

        fn digest_g2b15(bytes: &[u8]) -> [u8;32] {
            let mut hash = sha2::Sha256::new();
            hash.update(b"NOVBIT/HYBRID/STORAGE/CHECKSUM/V5");
            hash.update(bytes);
            hash.finalize().into()
        }

        fn pack_g2b15(
            block: &BranchBlockR32I<'_>,
        ) -> Result<Vec<u8>, StoreErrorR32LD> {
            let encoded = encode_block_g2b15(block)
                .map_err(|_| StoreErrorR32LD::Format)?;

            if encoded.is_empty()
                || encoded.len() > MAX_BLOCK_BYTES_G2B15
            {
                return Err(StoreErrorR32LD::Limit);
            }

            let mut bytes = MAGIC_G2B15_STORE.to_vec();

            bytes.extend_from_slice(
                &(encoded.len() as u64).to_be_bytes()
            );

            bytes.extend_from_slice(&encoded);

            let checksum = digest_g2b15(&bytes);
            bytes.extend_from_slice(&checksum);

            if bytes.len() > MAX_FILE_G2B15 {
                return Err(StoreErrorR32LD::Limit);
            }

            Ok(bytes)
        }

        fn unpack_g2b15(
            bytes: &[u8],
        ) -> Result<OwnedBlockR32LC, StoreErrorR32LD> {
            if bytes.len() > MAX_FILE_G2B15 {
                return Err(StoreErrorR32LD::Limit);
            }

            let header = MAGIC_G2B15_STORE.len() + 8;

            if bytes.len() < header + 32 {
                return Err(StoreErrorR32LD::Format);
            }

            if !bytes.starts_with(MAGIC_G2B15_STORE) {
                return Err(StoreErrorR32LD::Format);
            }

            let length = u64::from_be_bytes(
                bytes[MAGIC_G2B15_STORE.len()..header]
                    .try_into()
                    .map_err(|_| StoreErrorR32LD::Format)?
            );

            if length == 0
                || length > MAX_BLOCK_BYTES_G2B15 as u64
            {
                return Err(StoreErrorR32LD::Limit);
            }

            let end = header.checked_add(length as usize)
                .ok_or(StoreErrorR32LD::Limit)?;

            if end.checked_add(32) != Some(bytes.len()) {
                return Err(StoreErrorR32LD::Format);
            }

            let checksum = digest_g2b15(&bytes[..end]);

            if checksum.as_slice() != &bytes[end..] {
                return Err(StoreErrorR32LD::Integrity);
            }

            OwnedBlockR32LC::decode_g2b15(&bytes[header..end])
                .map_err(|_| StoreErrorR32LD::Format)
        }

        fn validate_stored_block_g2b15(
            parent: &GuardedSettlement,
            block: &OwnedBlockR32LC,
            now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            let mut candidate = parent.clone();
            let b = block.borrowed();

            candidate.apply_g2b15(
                b.parent,
                b.height,
                b.timestamp,
                now,
                b.transactions,
                b.reward,
                b.nonce, 8,
            ).map_err(|_| StoreErrorR32LD::Consensus)?;

            Ok(candidate)
        }

        fn load_block_g2b15(
            path: &std::path::Path,
            parent: &GuardedSettlement,
            now: u64,
        ) -> Result<(OwnedBlockR32LC, GuardedSettlement), StoreErrorR32LD> {
            use std::io::Read;

            let metadata = std::fs::symlink_metadata(path)
                .map_err(|_| StoreErrorR32LD::Io)?;

            if !metadata.file_type().is_file() {
                return Err(StoreErrorR32LD::Format);
            }

            if metadata.len() > MAX_FILE_G2B15 as u64 {
                return Err(StoreErrorR32LD::Limit);
            }

            let file = std::fs::File::open(path)
                .map_err(|_| StoreErrorR32LD::Io)?;

            let mut bytes = Vec::new();

            file.take(MAX_FILE_G2B15 as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| StoreErrorR32LD::Io)?;

            let block = unpack_g2b15(&bytes)?;

            let candidate = validate_stored_block_g2b15(
                parent, &block, now
            )?;

            Ok((block, candidate))
        }

        fn save_new_block_g2b15(
            path: &std::path::Path,
            parent: &GuardedSettlement,
            block: &BranchBlockR32I<'_>,
            now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            use std::io::Write;

            let bytes = pack_g2b15(block)?;

            let decoded = unpack_g2b15(&bytes)?;

            let candidate = validate_stored_block_g2b15(
                parent, &decoded, now
            )?;

            let directory = path.parent()
                .ok_or(StoreErrorR32LD::Format)?;

            let name = path.file_name()
                .ok_or(StoreErrorR32LD::Format)?;

            let mut temporary_name = name.to_os_string();
            temporary_name.push(".pending-g2b15");

            let temporary = directory.join(temporary_name);

            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        StoreErrorR32LD::Exists
                    } else {
                        StoreErrorR32LD::Io
                    }
                })?;

            let written = file.write_all(&bytes)
                .and_then(|_| file.sync_all());

            drop(file);

            if written.is_err() {
                let _ = std::fs::remove_file(&temporary);
                return Err(StoreErrorR32LD::Io);
            }

            let published = std::fs::hard_link(
                &temporary, path
            );

            let _ = std::fs::remove_file(&temporary);

            published.map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    StoreErrorR32LD::Exists
                } else {
                    StoreErrorR32LD::Io
                }
            })?;

            Ok(candidate)
        }


        fn signed_block_g2b15<'a>(
            state: &GuardedSettlement,
            height: u64,
            txs: &'a [HybridSignedTransaction],
            reward: &'a HybridPaymentOutput,
        ) -> BranchBlockR32I<'a> {
            let parent = state.money.continuity.tip;
            let timestamp = 100000 + height * 600;
            let reward_id = canonical_reward_id_r32(
                NET_G2B15, parent, height, &reward.descriptor()
            ).unwrap();
            let ids: Vec<Id> = txs.iter().map(|tx| tx.intent().intent_id().unwrap()).collect();
            let transition = transition_id_r32d2(
                NET_G2B15, CHECK_G2B15, parent, height, &ids, Some(reward_id)
            );
            BranchBlockR32I {
                parent, height, timestamp, transactions: txs,
                reward: Some((reward_id, reward, Scalar::from(42u64))),
                nonce: nonce(state, transition, timestamp, true),
            }
        }

        #[test]
        fn r32b5leg2b15_v5_capacity() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 10101;
            const NOW: u64 = 100000 + HEIGHT * 600;
            assert_eq!(crate::block::MAX_TRANSACTIONS, 64);
            assert_eq!(MAX_BLOCK_BYTES_R32LC, 8 * 1024 * 1024);

            let start = Instant::now();
            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public, _recipient_secret) = generate_keys().unwrap();
            let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner, recipient);
            let reward = payment_r32k(owner, REWARD);
            let mut state = GuardedSettlement::new(
                NET_G2B15, CHECK_G2B15, [105;32], 100000
            ).unwrap();
            let mut inputs = Vec::new();

            // Build an isolated, genuine monetary fixture using V1 validation.
            for height in 1..HEIGHT {
                let b = signed_block_g2b15(&state, height, &[], &reward);
                if height <= 10001 {
                    inputs.push(b.reward.as_ref().unwrap().0);
                }
                state.apply(b.parent, b.height, b.timestamp, NOW,
                            b.transactions, b.reward, b.nonce).unwrap();
            }
            assert_eq!(state.money.issued, (HEIGHT - 1) * REWARD);
            assert_eq!(state.money.ledger.active_count(), 10100);
            let make = |input: Id, to: HybridOwner| {
                let intent = HybridIntent::new(
                    NET_G2B15, CHECK_G2B15, vec![input],
                    vec![payment_r32k(to, REWARD)], 0
                ).unwrap();
                let context = SpendContext {
                    network: NET_G2B15, checkpoint: CHECK_G2B15,
                    transaction: intent.intent_id().unwrap(), input,
                    owner: owner.identity(),
                };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                HybridSignedTransaction::new(intent, vec![auth]).unwrap()
            };
            let mut txs = Vec::new();
            for &input in &inputs {
                assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                txs.push(make(input, recipient));
            }
            assert_eq!(txs.len(), 10001);
            println!("G2B15_SETUP_MS={}|LOGICAL_CPUS={}", start.elapsed().as_millis(),
                std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
            let baseline = state.clone();

            assert_eq!(MAX_TX_G2B8, 1000);
            assert_eq!(MAX_TX_G2B11, 2000);
            assert_eq!(MAX_BLOCK_BYTES_G2B11, 16 * 1024 * 1024);
            assert_eq!(MAX_TX_G2B13, 5000);
            assert_eq!(MAX_BLOCK_BYTES_G2B13, 40 * 1024 * 1024);
            assert_eq!(MAX_TX_G2B15, 10000);
            assert_eq!(MAX_BLOCK_BYTES_G2B15, 80 * 1024 * 1024);
            let over = signed_block_g2b15(&state, HEIGHT, &txs, &reward);
            assert!(encode_block_g2b15(&over).is_err());
            let mut trial = state.clone();
            assert_eq!(trial.apply_g2b15(over.parent, over.height, over.timestamp, NOW,
                over.transactions, over.reward, over.nonce, 8), Err(MoneyError::InvalidContext));
            assert_eq!(trial, baseline);
            println!("G2B15_LIMIT_10001_REJECTED");

            // Separate codec boundaries from cryptographic throughput.
            let mut cap = Vec::with_capacity(MAX_BLOCK_BYTES_G2B15 + 1);
            cap.resize(MAX_BLOCK_BYTES_G2B15 - 1, 0u8);
            append_g2b15(&mut cap, &[0]).unwrap();
            assert!(append_g2b15(&mut cap, &[0]).is_err());
            cap.push(0);
            assert!(OwnedBlockR32LC::decode_g2b15(&cap).is_err());
            drop(cap);
            let old_small = signed_block_g2b15(&state, HEIGHT, &txs[..64], &reward);
            let old_wire = encode_block_g2b13(&old_small).unwrap();
            assert!(OwnedBlockR32LC::decode_g2b15(&old_wire).is_err());
            let new_wire = encode_block_g2b15(&old_small).unwrap();
            assert!(OwnedBlockR32LC::decode_g2b13(&new_wire).is_err());
            println!("G2B15_V1_V2_V3_V4_LIMITS_PRESERVED_V5_DOMAIN_SEPARATE");

            for n in [5000usize, 7500, 10000] {
                let block = signed_block_g2b15(&state, HEIGHT, &txs[..n], &reward);
                let start = Instant::now();
                let bytes = encode_block_g2b15(&block).unwrap();
                let encode_us = start.elapsed().as_micros();
                assert!(bytes.len() <= MAX_BLOCK_BYTES_G2B15);
                if n == 10000 { assert!(bytes.len() > MAX_BLOCK_BYTES_G2B13); }
                assert!(OwnedBlockR32LC::decode_g2b8(&bytes).is_err());
                assert!(OwnedBlockR32LC::decode_g2b11(&bytes).is_err());
                assert!(OwnedBlockR32LC::decode_g2b13(&bytes).is_err());
                if n > 5000 {
                    let mut legacy = state.clone();
                    assert_eq!(legacy.apply_g2b13(block.parent, block.height, block.timestamp, NOW,
                        block.transactions, block.reward, block.nonce, 8), Err(MoneyError::InvalidContext));
                    assert_eq!(legacy, baseline);
                }
                let start = Instant::now();
                let decoded = OwnedBlockR32LC::decode_g2b15(&bytes).unwrap();
                let decode_us = start.elapsed().as_micros();
                let b = decoded.borrowed();
                assert_eq!(b.transactions.len(), n);
                assert!(b.transactions.iter().all(|tx| tx.intent().fee() == 0));
                let mut reference = state.clone();
                let start = Instant::now();
                reference.apply_seq_g2b15(b.parent, b.height, b.timestamp, NOW,
                    b.transactions, b.reward, b.nonce).unwrap();
                let seq_us = start.elapsed().as_micros();
                assert_eq!(reference.money.height, HEIGHT);
                assert_eq!(reference.money.issued, HEIGHT * REWARD);
                assert_eq!(reference.money.ledger.active_count(), HEIGHT as usize);
                for (i, input) in inputs.iter().enumerate() {
                    assert_eq!(reference.money.ledger.contains(input), i >= n);
                }
                for tx in b.transactions {
                    assert!(reference.money.ledger.contains(&tx.intent().output_records().unwrap()[0].id));
                }
                let mut times = Vec::new();
                for _ in 0..3 {
                    let mut trial = state.clone();
                    let start = Instant::now();
                    assert!(trial.apply_g2b15(b.parent, b.height, b.timestamp, NOW,
                        b.transactions, b.reward, b.nonce, 8).unwrap());
                    times.push(start.elapsed().as_micros());
                    assert_eq!(trial, reference);
                    assert_eq!(state, baseline);
                }
                times.sort_unstable();
                println!("G2B15|TX={}|BYTES={}|ENCODE_US={}|DECODE_US={}|SEQ_US={}|WORKERS=8|PAR_MIN_US={}|PAR_MEDIAN_US={}|PAR_MAX_US={}",
                    n, bytes.len(), encode_us, decode_us, seq_us, times[0], times[1], times[2]);

                if n == 10000 {
                    let mut malformed = bytes.clone();
                    let offset = MAGIC_G2B15.len() + 32 + 24;
                    malformed[offset..offset+4].copy_from_slice(&10001u32.to_be_bytes());
                    assert!(OwnedBlockR32LC::decode_g2b15(&malformed).is_err());
                    assert!(OwnedBlockR32LC::decode_g2b15(&bytes[..bytes.len()-1]).is_err());
                    drop(malformed);
                    // Separate V5 disk format with bounded decoding and checksum.
                    let dir = TempStoreR32LD::new();
                    let path = dir.0.join("v5-10000.nvb");
                    let start = Instant::now();
                    let saved = save_new_block_g2b15(&path, &state, &b, NOW).unwrap();
                    let save_us = start.elapsed().as_micros();
                    assert_eq!(saved, reference);
                    let start = Instant::now();
                    let (_, restored) = load_block_g2b15(&path, &state, NOW).unwrap();
                    let load_us = start.elapsed().as_micros();
                    assert_eq!(restored, reference);
                    let mut raw = std::fs::read(&path).unwrap();
                    assert!(unpack_g2b9(&raw).is_err());
                    assert!(unpack_g2b11(&raw).is_err());
                    assert!(unpack_g2b13(&raw).is_err());
                    let disk_bytes = raw.len();
                    let mid = raw.len()/2;
                    raw[mid] ^= 1;
                    assert!(matches!(unpack_g2b15(&raw), Err(StoreErrorR32LD::Integrity)));
                    assert!(unpack_g2b15(&raw[..raw.len()-1]).is_err());
                    let corrupt = dir.0.join("corrupt.nvb");
                    write_new_r32leg2a(&corrupt, &raw);
                    assert!(matches!(load_block_g2b15(&corrupt, &state, NOW), Err(StoreErrorR32LD::Integrity)));
                    assert_eq!(state, baseline);
                    println!("G2B15_DISK_BYTES={}|SAVE_US={}|LOAD_US={}", disk_bytes, save_us, load_us);
                    println!("G2B15_V5_STORAGE_CORRUPTION_REJECTED");
                }
            }

            // Exercise both signature components through the new V5 path.
            for quantum in [false, true] {
                let mut wire = txs[1].canonical_bytes().unwrap();
                let at = wire.len() - 3309 - (if quantum { 0 } else { 64 });
                wire[at] ^= 1;
                let forged = HybridSignedTransaction::decode_canonical_r32lb(&wire).unwrap();
                let good = HybridSignedTransaction::decode_canonical_r32lb(
                    &txs[0].canonical_bytes().unwrap()).unwrap();
                let pair = vec![good, forged];
                let bad = signed_block_g2b15(&state, HEIGHT, &pair, &reward);
                let mut trial = state.clone();
                assert_eq!(trial.apply_fast_g2b15(bad.parent, bad.height, bad.timestamp, NOW,
                    bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
                assert_eq!(trial, baseline);
                assert_eq!(trial.apply_g2b15(bad.parent, bad.height, bad.timestamp, NOW,
                    bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
                assert_eq!(trial, baseline);
            }
            println!("G2B15_BOTH_SIGNATURES_REQUIRED");

            // At maximum capacity, try a distinct valid second spend of the
            // first input at the opposite end of the parallel batch.
            txs.truncate(9999);
            txs.push(make(inputs[0], owner));
            assert_ne!(txs[0].intent().intent_id().unwrap(), txs[9999].intent().intent_id().unwrap());
            let bad = signed_block_g2b15(&state, HEIGHT, &txs, &reward);
            let mut trial = state.clone();
            assert_eq!(trial.apply_fast_g2b15(bad.parent, bad.height, bad.timestamp, NOW,
                bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
            assert_eq!(trial, baseline);
            assert_eq!(trial.apply_g2b15(bad.parent, bad.height, bad.timestamp, NOW,
                bad.transactions, bad.reward, bad.nonce, 8), Err(MoneyError::InvalidAuthorization));
            assert_eq!(trial, baseline);
            println!("G2B15_10000_DOUBLE_SPEND_ATOMIC_REJECTED");
            println!("G2B15_10000_FULL_STATE_EQUIVALENCE_OK");
        }

        fn anchor_g2b16() -> GuardedSettlement {
            GuardedSettlement::new(NET_G2B15, CHECK_G2B15, [105;32], 100000).unwrap()
        }

        fn reference_g2b16(state: &GuardedSettlement) -> TrustedRecoveryR32LEG1 {
            let mut selector = BranchSelectorR32I::new(
                NET_G2B15, CHECK_G2B15, [105;32], 100000
            ).unwrap();
            selector.active = state.clone();
            TrustedRecoveryR32LEG1::capture(&selector)
        }

        // A test-only, canonically ordered fingerprint of the monetary state.
        // It is not a production checkpoint or an external trust anchor.
        fn monetary_fingerprint_g2b16(state: &GuardedSettlement) -> Id {
            let mut h = sha2::Sha256::new();
            h.update(b"NOVBIT/G2B16/TEST/MONETARY/STATE/V1");
            let money = &state.money;
            h.update(money.ledger.network);
            h.update(money.ledger.checkpoint);
            h.update(money.continuity.tip);
            h.update(money.continuity.height.to_be_bytes());
            h.update(money.height.to_be_bytes());
            h.update(money.issued.to_be_bytes());
            h.update((money.ledger.active.len() as u64).to_be_bytes());
            for (id, (owner, commitment)) in &money.ledger.active {
                h.update(id);
                h.update(owner.identity());
                h.update(commitment);
            }
            h.update((money.ledger.known.len() as u64).to_be_bytes());
            for id in &money.ledger.known { h.update(id); }
            h.update((money.maturity.created.len() as u64).to_be_bytes());
            for (id, height) in &money.maturity.created {
                h.update(id);
                h.update(height.to_be_bytes());
            }
            h.update((money.maturity.known.len() as u64).to_be_bytes());
            for id in &money.maturity.known { h.update(id); }
            h.update(state.work_tip);
            h.update(state.cumulative_work.to_be_bytes());
            h.finalize().into()
        }

        fn publication_g2b16(reference: &TrustedRecoveryR32LEG1, fingerprint: Id) -> Vec<u8> {
            let mut bytes = b"NOVBIT/HYBRID/ACTIVE/G2B16/V5".to_vec();
            bytes.extend_from_slice(&encode_reference_r32leg2a(reference));
            bytes.extend_from_slice(&fingerprint);
            let checksum = digest_g2b15(&bytes);
            bytes.extend_from_slice(&checksum);
            bytes
        }

        #[test]
        fn r32b5leg2b16_storage_worker() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::time::Instant;

            let mode = match std::env::var("NOVBIT_G2B16_MODE") {
                Ok(value) => value,
                Err(_) => return,
            };
            let root = std::path::PathBuf::from(
                std::env::var_os("NOVBIT_G2B16_ROOT").unwrap()
            );
            const REWARD: u64 = 50 * 100_000_000;
            const HEIGHT: u64 = 10101;
            const NOW: u64 = 100000 + (HEIGHT + 1) * 600;

            let publication = root.join("active-v5.nvm");
            let final_path = root.join("block-v5-10101.nvb");
            let reference_path = root.join("trusted.test");

            if mode == "write" {
                let (public, secret) = generate_keys().unwrap();
                let owner = HybridOwner::from_public_key(&public).unwrap();
                let (recipient_public, _) = generate_keys().unwrap();
                let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
                assert_ne!(owner, recipient);
                let reward = payment_r32k(owner, REWARD);
                let mut state = anchor_g2b16();
                let mut inputs = Vec::new();

                let start = Instant::now();
                for height in 1..HEIGHT {
                    let b = signed_block_g2b15(&state, height, &[], &reward);
                    if height <= 10000 {
                        inputs.push(b.reward.as_ref().unwrap().0);
                    }
                    let path = root.join(format!("block-v1-{}.nvb", height));
                    state = save_new_block_r32ld(&path, &state, &b, NOW).unwrap();
                }
                println!("G2B16_V1_PREFIX_SAVE_MS={}", start.elapsed().as_millis());

                assert_eq!(state.money.height, 10100);
                assert_eq!(state.money.issued, 10100 * REWARD);
                let make = |input: Id, to: HybridOwner| {
                    let intent = HybridIntent::new(
                        NET_G2B15, CHECK_G2B15, vec![input],
                        vec![payment_r32k(to, REWARD)], 0
                    ).unwrap();
                    let context = SpendContext {
                        network: NET_G2B15, checkpoint: CHECK_G2B15,
                        transaction: intent.intent_id().unwrap(), input,
                        owner: owner.identity(),
                    };
                    let auth = authorize_spend(&context, &public, &secret).unwrap();
                    HybridSignedTransaction::new(intent, vec![auth]).unwrap()
                };

                let mut txs = Vec::new();
                for &input in &inputs {
                    assert!(state.money.maturity.verify_spend(&input, HEIGHT).is_ok());
                    txs.push(make(input, recipient));
                }
                assert_eq!(txs.len(), 10000);
                let conflict = make(inputs[0], owner);
                assert_ne!(conflict.intent().intent_id().unwrap(),
                           txs[0].intent().intent_id().unwrap());

                // Prove the alternative spend is valid before committing the block.
                let alt_block = signed_block_g2b15(
                    &state, HEIGHT, std::slice::from_ref(&conflict), &reward
                );
                let mut alt = state.clone();
                alt.apply_g2b15(alt_block.parent, alt_block.height, alt_block.timestamp, NOW,
                               alt_block.transactions, alt_block.reward, alt_block.nonce, 8).unwrap();

                let block = signed_block_g2b15(&state, HEIGHT, &txs, &reward);
                let reward_id = block.reward.as_ref().unwrap().0;

                let start = Instant::now();
                let saved = save_new_block_g2b15(&final_path, &state, &block, NOW).unwrap();
                let save_us = start.elapsed().as_micros();
                assert_eq!(saved.money.height, HEIGHT);
                assert_eq!(saved.money.issued, HEIGHT * REWARD);
                assert_eq!(saved.money.ledger.active_count(), 10101);

                let original = std::fs::read(&final_path).unwrap();
                assert!(unpack_r32ld(&original).is_err());
                assert!(unpack_g2b9(&original).is_err());
                assert!(unpack_g2b11(&original).is_err());
                assert!(unpack_g2b13(&original).is_err());
                assert!(original.len() > MAX_FILE_G2B13);
                assert!(matches!(
                    save_new_block_g2b15(&final_path, &state, &block, NOW),
                    Err(StoreErrorR32LD::Exists)
                ));
                assert_eq!(std::fs::read(&final_path).unwrap(), original);
                println!("G2B16_DISK_BYTES={}|SAVE_US={}", original.len(), save_us);

                // Create a corrupted copy, not a modification of the committed file.
                let mut corrupt = original.clone();
                let mid = corrupt.len()/2;
                corrupt[mid] ^= 1;
                write_new_r32leg2a(&root.join("corrupted-v5.test"), &corrupt);
                assert!(matches!(unpack_g2b15(&corrupt), Err(StoreErrorR32LD::Integrity)));
                assert!(unpack_g2b15(&original[..original.len()-1]).is_err());
                drop(corrupt);

                // Tamper with the first quantum signature and recompute the
                // unkeyed storage checksum: the consensus must still reject it.
                let mut forged = original.clone();
                let block_start = MAGIC_G2B15_STORE.len() + 8;
                let len_offset = block_start + MAGIC_G2B15.len() + 32 + 24 + 4;
                let tx_len = u32::from_be_bytes(forged[len_offset..len_offset+4].try_into().unwrap()) as usize;
                let sig_offset = len_offset + 4 + tx_len - 3309;
                forged[sig_offset] ^= 1;
                let checksum_at = forged.len() - 32;
                let checksum = digest_g2b15(&forged[..checksum_at]);
                forged[checksum_at..].copy_from_slice(&checksum);
                assert!(unpack_g2b15(&forged).is_ok());
                write_new_r32leg2a(&root.join("forged-v5.test"), &forged);
                drop(forged);
                drop(original);

                let mut ids = Vec::new();
                for input in &inputs {
                    assert!(!saved.money.ledger.contains(input));
                    assert!(saved.money.ledger.known.contains(input));
                    ids.extend_from_slice(input);
                }
                for tx in &txs {
                    let record = tx.intent().output_records().unwrap()[0].id;
                    assert!(saved.money.ledger.contains(&record));
                    ids.extend_from_slice(&record);
                }
                ids.extend_from_slice(&reward_id);
                write_new_r32leg2a(&root.join("ids.test"), &ids);
                write_new_r32leg2a(&root.join("conflict.test"), &conflict.canonical_bytes().unwrap());

                // Test-only trust transfer. This is not a trusted production key store.
                let reference = reference_g2b16(&saved);
                write_new_r32leg2a(&reference_path, &encode_reference_r32leg2a(&reference));
                let fingerprint = monetary_fingerprint_g2b16(&saved);
                write_new_r32leg2a(&root.join("monetary.test"), &fingerprint);
                let pending = root.join("active-v5.pending");
                write_new_r32leg2a(&pending, &publication_g2b16(&reference, fingerprint));
                std::fs::hard_link(&pending, &publication).unwrap();
                std::fs::remove_file(&pending).unwrap();

                write_new_r32leg2a(&root.join("writer.pid"),
                                   std::process::id().to_string().as_bytes());
                write_new_r32leg2a(&root.join("g2b16.ready"), b"G2B16 PUBLISHED");
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            } else if mode == "read" {
                let writer = std::fs::read_to_string(root.join("writer.pid"))
                    .unwrap().parse::<u32>().unwrap();
                assert_ne!(writer, std::process::id());
                let reference = decode_reference_r32leg2a(&std::fs::read(&reference_path).unwrap());
                assert_eq!(reference.network, NET_G2B15);
                assert_eq!(reference.checkpoint, CHECK_G2B15);
                assert_eq!(reference.height, HEIGHT);
                let fingerprint: Id = std::fs::read(root.join("monetary.test")).unwrap().try_into().unwrap();
                assert_eq!(std::fs::read(&publication).unwrap(), publication_g2b16(&reference, fingerprint));

                let start = Instant::now();
                let mut state = anchor_g2b16();
                for height in 1..HEIGHT {
                    let path = root.join(format!("block-v1-{}.nvb", height));
                    let (_, next) = load_block_r32ld(&path, &state, NOW).unwrap();
                    state = next;
                }
                println!("G2B16_V1_PREFIX_REPLAY_MS={}", start.elapsed().as_millis());
                assert_eq!(state.money.height, 10100);
                let before = state.clone();
                assert!(matches!(
                    load_block_g2b15(&root.join("corrupted-v5.test"), &state, NOW),
                    Err(StoreErrorR32LD::Integrity)
                ));
                assert!(matches!(
                    load_block_g2b15(&root.join("missing-v5.test"), &state, NOW),
                    Err(StoreErrorR32LD::Io)
                ));
                assert_eq!(state, before);

                assert!(matches!(load_block_g2b15(&root.join("forged-v5.test"), &state, NOW),
                    Err(StoreErrorR32LD::Consensus)));
                assert_eq!(state, before);
                println!("G2B16_FORGED_SIGNATURE_WITH_VALID_CHECKSUM_REJECTED");

                let start = Instant::now();
                let (decoded, mut restored) = load_block_g2b15(&final_path, &state, NOW).unwrap();
                println!("G2B16_V5_LOAD_US={}", start.elapsed().as_micros());
                assert_eq!(reference_g2b16(&restored), reference);
                assert_eq!(monetary_fingerprint_g2b16(&restored), fingerprint);
                println!("G2B16_MONETARY_STATE_FINGERPRINT_OK");
                assert_eq!(restored.money.height, HEIGHT);
                assert_eq!(restored.money.issued, HEIGHT * REWARD);
                assert_eq!(restored.money.ledger.active_count(), 10101);
                assert_eq!(decoded.transactions.len(), 10000);

                let raw = std::fs::read(root.join("ids.test")).unwrap();
                assert_eq!(raw.len(), 20001 * 32);
                let ids: Vec<Id> = raw.chunks_exact(32).map(|p| p.try_into().unwrap()).collect();
                for (i, tx) in decoded.transactions.iter().enumerate() {
                    assert_eq!(tx.intent().fee(), 0);
                    assert_eq!(tx.intent().inputs(), &[ids[i]]);
                    assert!(!restored.money.ledger.contains(&ids[i]));
                    assert!(restored.money.ledger.known.contains(&ids[i]));
                    assert_eq!(tx.intent().output_records().unwrap()[0].id, ids[i+10000]);
                    assert!(restored.money.ledger.contains(&ids[i+10000]));
                }
                assert!(restored.money.ledger.contains(&ids[20000]));
                assert!(restored.money.maturity.verify_spend(&ids[20000], HEIGHT+99).is_err());
                assert!(restored.money.maturity.verify_spend(&ids[20000], HEIGHT+100).is_ok());

                let conflict = HybridSignedTransaction::decode_canonical_r32lb(
                    &std::fs::read(root.join("conflict.test")).unwrap()
                ).unwrap();
                assert_eq!(conflict.intent().inputs(), &[ids[0]]);
                assert_eq!(conflict.intent().fee(), 0);
                assert_ne!(conflict.intent().intent_id().unwrap(),
                           decoded.transactions[0].intent().intent_id().unwrap());

                let reward = payment_r32k(HybridOwner::from_identity([7;32]).unwrap(), REWARD);
                let before = restored.clone();
                for tx in [&decoded.transactions[0], &decoded.transactions[9999], &conflict] {
                    let b = signed_block_g2b15(
                        &restored, HEIGHT+1, std::slice::from_ref(tx), &reward
                    );
                    assert_eq!(restored.apply_g2b15(b.parent, b.height, b.timestamp, NOW,
                               b.transactions, b.reward, b.nonce, 8), Err(MoneyError::InvalidAuthorization));
                    assert_eq!(restored, before);
                }
                write_new_r32leg2a(&root.join("g2b16.ok"), b"G2B16 RECOVERED");
                println!("G2B16_10000_RESTORED_REPLAY_CONFLICT_CORRUPTION_REJECTED");
            } else {
                panic!("Invalid G2B16 mode");
            }
        }

        #[test]
        fn r32b5leg2b16_storage_crash_recovery() {
            use std::process::Command;
            use std::time::{Duration, Instant};
            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let executable = std::env::current_exe().unwrap();
            let launch = |mode: &str| {
                Command::new(&executable)
                    .arg("r32b5leg2b16_storage_worker")
                    .arg("--nocapture")
                    .arg("--test-threads=1")
                    .env("NOVBIT_G2B16_MODE", mode)
                    .env("NOVBIT_G2B16_ROOT", root)
                    .spawn().unwrap()
            };
            let mut writer = launch("write");
            let deadline = Instant::now() + Duration::from_secs(1800);
            let mut ready = false;
            while Instant::now() < deadline {
                if std::fs::read(root.join("g2b16.ready")).ok().as_deref()
                    == Some(b"G2B16 PUBLISHED".as_slice()) {
                    ready = true;
                    break;
                }
                if writer.try_wait().unwrap().is_some() { break; }
                std::thread::sleep(Duration::from_millis(100));
            }
            let running = writer.try_wait().unwrap().is_none();
            if running { writer.kill().unwrap(); }
            let status = writer.wait().unwrap();
            assert!(ready && running && !status.success(), "Writer stopped before publication");

            let mut reader = launch("read");
            let deadline = Instant::now() + Duration::from_secs(1800);
            let status = loop {
                if let Some(status) = reader.try_wait().unwrap() { break status; }
                if Instant::now() >= deadline {
                    reader.kill().unwrap();
                    reader.wait().unwrap();
                    panic!("Reader timeout");
                }
                std::thread::sleep(Duration::from_millis(100));
            };
            assert!(status.success());
            assert_eq!(std::fs::read(root.join("g2b16.ok")).unwrap(), b"G2B16 RECOVERED");
        }

        // G2B17: test-only bounded TCP transport, loopback only.
        // This is NOT a public P2P protocol, admission layer or production node.
        const FRAME_MAX_G2B17: usize = 1024 * 1024;
        const HELLO_G2B17: &[u8] = b"NOVBIT/G2B17/LOOPBACK/V1";

        fn send_frame_g2b17(
            stream: &mut std::net::TcpStream, bytes: &[u8]
        ) -> std::io::Result<()> {
            use std::io::Write;
            if bytes.is_empty() || bytes.len() > FRAME_MAX_G2B17 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame size"));
            }
            stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
            stream.write_all(bytes)
        }

        fn read_frame_g2b17(stream: &mut std::net::TcpStream) -> std::io::Result<Vec<u8>> {
            use std::io::Read;
            let mut length = [0u8;4];
            stream.read_exact(&mut length)?;
            let n = u32::from_be_bytes(length) as usize;
            if n == 0 || n > FRAME_MAX_G2B17 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame size"));
            }
            let mut bytes = vec![0u8;n];
            stream.read_exact(&mut bytes)?;
            Ok(bytes)
        }

        fn configure_g2b17(stream: &std::net::TcpStream) {
            let timeout = Some(std::time::Duration::from_secs(60));
            stream.set_read_timeout(timeout).unwrap();
            stream.set_write_timeout(timeout).unwrap();
            stream.set_nodelay(true).unwrap();
        }

        fn hello_g2b17(network: Id) -> Vec<u8> {
            let mut hello = HELLO_G2B17.to_vec();
            hello.extend_from_slice(&network);
            hello.extend_from_slice(&CHECK_G2B15);
            hello
        }

        fn apply_wire_g2b17(
            state: &GuardedSettlement, bytes: &[u8], now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            let decoded = unpack_g2b15(bytes)?;
            validate_stored_block_g2b15(state, &decoded, now)
        }

        #[test]
        fn r32b5leg2b17_tcp_receiver() {
            use std::io::{Read, Write};
            let root = match std::env::var_os("NOVBIT_G2B17_ROOT") {
                Some(p) => std::path::PathBuf::from(p),
                None => return,
            };
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            write_new_r32leg2a(&root.join("port.test"),
                listener.local_addr().unwrap().port().to_string().as_bytes());
            write_new_r32leg2a(&root.join("ready.test"), b"READY");
            let expected = hello_g2b17(NET_G2B15);

            let (mut wrong, address) = listener.accept().unwrap();
            assert!(address.ip().is_loopback());
            configure_g2b17(&wrong);
            let mut hello = vec![0; expected.len()];
            wrong.read_exact(&mut hello).unwrap();
            assert_ne!(hello, expected);
            wrong.write_all(&[0]).unwrap();
            drop(wrong);
            println!("G2B17_WRONG_NETWORK_REJECTED");

            let (mut stream, address) = listener.accept().unwrap();
            assert!(address.ip().is_loopback());
            configure_g2b17(&stream);
            stream.read_exact(&mut hello).unwrap();
            assert_eq!(hello, expected);
            stream.write_all(&[1]).unwrap();
            stream.write_all(&std::process::id().to_be_bytes()).unwrap();
            let mut state = anchor_g2b16();
            const NOW: u64 = 100000 + 104 * 600;

            // 101 reward blocks, then invalid/valid/replayed transaction blocks.
            for index in 0..105 {
                let wire = read_frame_g2b17(&mut stream).unwrap();
                let before = state.clone();
                let expected_ok = index < 101 || index == 103;
                let result = apply_wire_g2b17(&state, &wire, NOW);
                assert_eq!(result.is_ok(), expected_ok, "frame {}", index);
                let accepted = match result {
                    Ok(next) => { state = next; 1u8 }
                    Err(_) => { assert_eq!(state, before); 0u8 }
                };
                if index == 101 { println!("G2B17_CORRUPT_BLOCK_REJECTED"); }
                if index == 102 { println!("G2B17_FORGED_SIGNATURE_REJECTED"); }
                if index == 104 { println!("G2B17_REPLAY_REJECTED"); }
                stream.write_all(&[accepted]).unwrap();
                stream.write_all(&monetary_fingerprint_g2b16(&state)).unwrap();
            }
            assert_eq!(state.money.height, 102);
            assert_eq!(state.money.issued, 102 * 50 * 100_000_000);
            assert_eq!(state.money.ledger.active_count(), 102);

            // Oversize header must be rejected before allocating/reading payload.
            let error = read_frame_g2b17(&mut stream).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            stream.write_all(&[0]).unwrap();
            println!("G2B17_OVERSIZE_FRAME_REJECTED");
            println!("G2B17_RECEIVER_STATE_OK");
        }

        #[test]
        fn r32b5leg2b17_tcp_two_processes() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::io::{Read, Write};
            use std::process::{Child, Command};
            use std::time::{Duration, Instant};

            struct ReceiverGuard(Child);
            impl Drop for ReceiverGuard {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }

            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let mut child = ReceiverGuard(Command::new(std::env::current_exe().unwrap())
                .arg("r32b5leg2b17_tcp_receiver")
                .arg("--nocapture").arg("--test-threads=1")
                .env("NOVBIT_G2B17_ROOT", root).spawn().unwrap());
            let deadline = Instant::now() + Duration::from_secs(30);
            while std::fs::read(root.join("ready.test")).ok().as_deref() != Some(b"READY".as_slice()) {
                assert!(Instant::now() < deadline, "receiver startup timeout");
                assert!(child.0.try_wait().unwrap().is_none(), "receiver exited");
                std::thread::sleep(Duration::from_millis(50));
            }
            let port = std::fs::read_to_string(root.join("port.test")).unwrap().parse::<u16>().unwrap();
            let addr = std::net::SocketAddr::from(([127,0,0,1],port));
            let connect = || {
                let s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(10)).unwrap();
                configure_g2b17(&s);
                s
            };
            let mut wrong = connect();
            wrong.write_all(&hello_g2b17([0;32])).unwrap();
            let mut ack = [0u8;1];
            wrong.read_exact(&mut ack).unwrap();
            assert_eq!(ack, [0]);
            drop(wrong);

            let mut stream = connect();
            stream.write_all(&hello_g2b17(NET_G2B15)).unwrap();
            stream.read_exact(&mut ack).unwrap();
            assert_eq!(ack, [1]);
            let mut pid = [0u8;4];
            stream.read_exact(&mut pid).unwrap();
            assert_eq!(u32::from_be_bytes(pid), child.0.id());
            assert_ne!(u32::from_be_bytes(pid), std::process::id());

            const REWARD: u64 = 50 * 100_000_000;
            const NOW: u64 = 100000 + 104 * 600;
            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public, _) = generate_keys().unwrap();
            let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner, recipient);
            let reward = payment_r32k(owner, REWARD);
            let mut state = anchor_g2b16();
            let mut inputs = Vec::new();
            let mut total_bytes = 0usize;
            let transfer = |stream: &mut std::net::TcpStream, bytes: &[u8],
                            accepted: bool, expected: &GuardedSettlement| {
                send_frame_g2b17(stream, bytes).unwrap();
                let mut code = [0u8;1];
                let mut fingerprint = [0u8;32];
                stream.read_exact(&mut code).unwrap();
                stream.read_exact(&mut fingerprint).unwrap();
                assert_eq!(code, [accepted as u8]);
                assert_eq!(fingerprint, monetary_fingerprint_g2b16(expected));
            };

            let start = Instant::now();
            for height in 1..102 {
                let b = signed_block_g2b15(&state, height, &[], &reward);
                if height <= 2 { inputs.push(b.reward.as_ref().unwrap().0); }
                let wire = pack_g2b15(&b).unwrap();
                state = apply_wire_g2b17(&state, &wire, NOW).unwrap();
                transfer(&mut stream, &wire, true, &state);
                total_bytes += wire.len();
            }
            assert_eq!(state.money.height, 101);
            println!("G2B17_PREFIX_BLOCKS=101|BYTES={}|MS={}", total_bytes, start.elapsed().as_millis());

            let make = |input: Id, to: HybridOwner| {
                let intent = HybridIntent::new(NET_G2B15, CHECK_G2B15, vec![input],
                    vec![payment_r32k(to, REWARD)], 0).unwrap();
                let context = SpendContext { network: NET_G2B15, checkpoint: CHECK_G2B15,
                    transaction: intent.intent_id().unwrap(), input, owner: owner.identity() };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                HybridSignedTransaction::new(intent, vec![auth]).unwrap()
            };
            let txs = vec![make(inputs[0], recipient), make(inputs[1], recipient)];
            let block = signed_block_g2b15(&state, 102, &txs, &reward);
            let wire = pack_g2b15(&block).unwrap();
            let next = apply_wire_g2b17(&state, &wire, NOW).unwrap();
            let mut corrupt = wire.clone();
            let mid = corrupt.len()/2;
            corrupt[mid] ^= 1;
            transfer(&mut stream, &corrupt, false, &state);

            // Change the first quantum signature and recompute storage checksum.
            let mut forged = wire.clone();
            let pos = MAGIC_G2B15_STORE.len()+8+MAGIC_G2B15.len()+32+24+4;
            let tx_len = u32::from_be_bytes(forged[pos..pos+4].try_into().unwrap()) as usize;
            forged[pos+4+tx_len-3309] ^= 1;
            let checksum_at = forged.len()-32;
            let checksum = digest_g2b15(&forged[..checksum_at]);
            forged[checksum_at..].copy_from_slice(&checksum);
            assert!(unpack_g2b15(&forged).is_ok());
            transfer(&mut stream, &forged, false, &state);

            let start = Instant::now();
            transfer(&mut stream, &wire, true, &next);
            println!("G2B17_TX=2|BYTES={}|ROUNDTRIP_VALIDATE_US={}", wire.len(), start.elapsed().as_micros());
            transfer(&mut stream, &wire, false, &next);
            for (input, tx) in inputs.iter().zip(&txs) {
                assert!(!next.money.ledger.contains(input));
                assert!(next.money.ledger.contains(&tx.intent().output_records().unwrap()[0].id));
                assert_eq!(tx.intent().fee(), 0);
            }
            stream.write_all(&((FRAME_MAX_G2B17+1) as u32).to_be_bytes()).unwrap();
            stream.read_exact(&mut ack).unwrap();
            assert_eq!(ack, [0]);
            drop(stream);
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() { assert!(status.success()); break; }
                assert!(Instant::now() < deadline, "receiver exit timeout");
                std::thread::sleep(Duration::from_millis(50));
            }
            println!("G2B17_TWO_PROCESSES_TCP_STATE_EQUAL_OK");
        }

        // G2B18: test-only bounded TCP transport, loopback only.
        // This is NOT a public P2P protocol, admission layer or production node.
        const FRAME_MAX_G2B18: usize = MAX_FILE_G2B15;
        const PREFIX_G2B18: usize = 10100;
        const TX_COUNT_G2B18: usize = 10000;
        const HELLO_G2B18: &[u8] = b"NOVBIT/G2B18/LOOPBACK/V1";

        fn send_frame_g2b18(
            stream: &mut std::net::TcpStream, bytes: &[u8]
        ) -> std::io::Result<()> {
            use std::io::Write;
            if bytes.is_empty() || bytes.len() > FRAME_MAX_G2B18 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame size"));
            }
            stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
            stream.write_all(bytes)
        }

        fn read_frame_g2b18(stream: &mut std::net::TcpStream) -> std::io::Result<Vec<u8>> {
            use std::io::Read;
            let mut length = [0u8;4];
            stream.read_exact(&mut length)?;
            let n = u32::from_be_bytes(length) as usize;
            if n == 0 || n > FRAME_MAX_G2B18 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame size"));
            }
            let mut bytes = vec![0u8;n];
            stream.read_exact(&mut bytes)?;
            Ok(bytes)
        }

        fn configure_g2b18(stream: &std::net::TcpStream) {
            let timeout = Some(std::time::Duration::from_secs(900));
            stream.set_read_timeout(timeout).unwrap();
            stream.set_write_timeout(timeout).unwrap();
            stream.set_nodelay(true).unwrap();
        }

        fn hello_g2b18(network: Id) -> Vec<u8> {
            let mut hello = HELLO_G2B18.to_vec();
            hello.extend_from_slice(&network);
            hello.extend_from_slice(&CHECK_G2B15);
            hello
        }

        fn apply_wire_g2b18(
            state: &GuardedSettlement, bytes: &[u8], now: u64,
        ) -> Result<GuardedSettlement, StoreErrorR32LD> {
            let decoded = unpack_g2b15(bytes)?;
            validate_stored_block_g2b15(state, &decoded, now)
        }

        #[test]
        fn r32b5leg2b18_tcp_receiver() {
            use std::io::{Read, Write};
            let root = match std::env::var_os("NOVBIT_G2B18_ROOT") {
                Some(p) => std::path::PathBuf::from(p),
                None => return,
            };
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            write_new_r32leg2a(&root.join("port.test"),
                listener.local_addr().unwrap().port().to_string().as_bytes());
            write_new_r32leg2a(&root.join("ready.test"), b"READY");
            let expected = hello_g2b18(NET_G2B15);

            let (mut wrong, address) = listener.accept().unwrap();
            assert!(address.ip().is_loopback());
            configure_g2b18(&wrong);
            let mut hello = vec![0; expected.len()];
            wrong.read_exact(&mut hello).unwrap();
            assert_ne!(hello, expected);
            wrong.write_all(&[0]).unwrap();
            drop(wrong);
            println!("G2B18_WRONG_NETWORK_REJECTED");

            let (mut stream, address) = listener.accept().unwrap();
            assert!(address.ip().is_loopback());
            configure_g2b18(&stream);
            stream.read_exact(&mut hello).unwrap();
            assert_eq!(hello, expected);
            stream.write_all(&[1]).unwrap();
            stream.write_all(&std::process::id().to_be_bytes()).unwrap();
            let mut state = anchor_g2b16();
            const NOW: u64 = 100000 + 10103 * 600;

            // 10100 reward blocks, then invalid/valid/replayed transaction blocks.
            for index in 0..PREFIX_G2B18+4 {
                let read_start = std::time::Instant::now();
                let wire = read_frame_g2b18(&mut stream).unwrap();
                let read_us = read_start.elapsed().as_micros();
                let expected_ok = index < PREFIX_G2B18 || index == PREFIX_G2B18+2;
                let before = if expected_ok { None } else { Some(state.clone()) };
                let validate_start = std::time::Instant::now();
                let result = if index == PREFIX_G2B18+2 {
                    let decoded = unpack_g2b15(&wire).unwrap();
                    assert_eq!(decoded.transactions.len(), TX_COUNT_G2B18);
                    assert!(decoded.transactions.iter().all(|tx| tx.intent().fee() == 0));
                    assert!(wire.len() > MAX_FILE_G2B13);
                    validate_stored_block_g2b15(&state, &decoded, NOW)
                } else { apply_wire_g2b18(&state, &wire, NOW) };
                if index == PREFIX_G2B18+2 {
                    println!("G2B18_RECEIVER_TX=10000|BYTES={}|READ_WAIT_US={}|DECODE_VALIDATE_US={}",
                        wire.len(), read_us, validate_start.elapsed().as_micros());
                }
                assert_eq!(result.is_ok(), expected_ok, "frame {}", index);
                let accepted = match result {
                    Ok(next) => { state = next; 1u8 }
                    Err(_) => { assert_eq!(&state, before.as_ref().unwrap()); 0u8 }
                };
                if index == PREFIX_G2B18 { println!("G2B18_CORRUPT_BLOCK_REJECTED"); }
                if index == PREFIX_G2B18+1 { println!("G2B18_FORGED_SIGNATURE_REJECTED"); }
                if index == PREFIX_G2B18+3 { println!("G2B18_REPLAY_REJECTED"); }
                stream.write_all(&[accepted]).unwrap();
                if index >= PREFIX_G2B18 || (index+1) % 1000 == 0 || index+1 == PREFIX_G2B18 {
                    stream.write_all(&monetary_fingerprint_g2b16(&state)).unwrap();
                }
            }
            assert_eq!(state.money.height, 10101);
            assert_eq!(state.money.issued, 10101 * 50 * 100_000_000);
            assert_eq!(state.money.ledger.active_count(), 10101);

            // Oversize header must be rejected before allocating/reading payload.
            let error = read_frame_g2b18(&mut stream).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            stream.write_all(&[0]).unwrap();
            println!("G2B18_OVERSIZE_FRAME_REJECTED");
            println!("G2B18_RECEIVER_STATE_OK");
        }

        #[test]
        fn r32b5leg2b18_tcp_two_processes() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::io::{Read, Write};
            use std::process::{Child, Command};
            use std::time::{Duration, Instant};

            struct ReceiverGuard(Child);
            impl Drop for ReceiverGuard {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }

            let directory = TempStoreR32LD::new();
            let root = &directory.0;
            let mut child = ReceiverGuard(Command::new(std::env::current_exe().unwrap())
                .arg("r32b5leg2b18_tcp_receiver")
                .arg("--nocapture").arg("--test-threads=1")
                .env("NOVBIT_G2B18_ROOT", root).spawn().unwrap());
            let deadline = Instant::now() + Duration::from_secs(30);
            while std::fs::read(root.join("ready.test")).ok().as_deref() != Some(b"READY".as_slice()) {
                assert!(Instant::now() < deadline, "receiver startup timeout");
                assert!(child.0.try_wait().unwrap().is_none(), "receiver exited");
                std::thread::sleep(Duration::from_millis(50));
            }
            let port = std::fs::read_to_string(root.join("port.test")).unwrap().parse::<u16>().unwrap();
            let addr = std::net::SocketAddr::from(([127,0,0,1],port));
            let connect = || {
                let s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(10)).unwrap();
                configure_g2b18(&s);
                s
            };
            let mut wrong = connect();
            wrong.write_all(&hello_g2b18([0;32])).unwrap();
            let mut ack = [0u8;1];
            wrong.read_exact(&mut ack).unwrap();
            assert_eq!(ack, [0]);
            drop(wrong);

            let mut stream = connect();
            stream.write_all(&hello_g2b18(NET_G2B15)).unwrap();
            stream.read_exact(&mut ack).unwrap();
            assert_eq!(ack, [1]);
            let mut pid = [0u8;4];
            stream.read_exact(&mut pid).unwrap();
            assert_eq!(u32::from_be_bytes(pid), child.0.id());
            assert_ne!(u32::from_be_bytes(pid), std::process::id());

            const REWARD: u64 = 50 * 100_000_000;
            const NOW: u64 = 100000 + 10103 * 600;
            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public, _) = generate_keys().unwrap();
            let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner, recipient);
            let reward = payment_r32k(owner, REWARD);
            let mut state = anchor_g2b16();
            let mut inputs = Vec::new();
            let mut total_bytes = 0usize;
            let transfer = |stream: &mut std::net::TcpStream, bytes: &[u8],
                            accepted: bool, expected: &GuardedSettlement| {
                send_frame_g2b18(stream, bytes).unwrap();
                let mut code = [0u8;1];
                let mut fingerprint = [0u8;32];
                stream.read_exact(&mut code).unwrap();
                stream.read_exact(&mut fingerprint).unwrap();
                assert_eq!(code, [accepted as u8]);
                assert_eq!(fingerprint, monetary_fingerprint_g2b16(expected));
            };

            let start = Instant::now();
            for height in 1..=PREFIX_G2B18 as u64 {
                let b = signed_block_g2b15(&state, height, &[], &reward);
                if height <= TX_COUNT_G2B18 as u64 { inputs.push(b.reward.as_ref().unwrap().0); }
                let wire = pack_g2b15(&b).unwrap();
                state = apply_wire_g2b18(&state, &wire, NOW).unwrap();
                send_frame_g2b18(&mut stream, &wire).unwrap();
                stream.read_exact(&mut ack).unwrap();
                assert_eq!(ack, [1]);
                if height % 1000 == 0 || height == PREFIX_G2B18 as u64 {
                    let mut fingerprint = [0u8;32];
                    stream.read_exact(&mut fingerprint).unwrap();
                    assert_eq!(fingerprint, monetary_fingerprint_g2b16(&state));
                    println!("G2B18_PREFIX_CHECKPOINT={}", height);
                }
                total_bytes += wire.len();
            }
            assert_eq!(state.money.height, 10100);
            println!("G2B18_PREFIX_BLOCKS=10100|BYTES={}|MS={}", total_bytes, start.elapsed().as_millis());

            let make = |input: Id, to: HybridOwner| {
                let intent = HybridIntent::new(NET_G2B15, CHECK_G2B15, vec![input],
                    vec![payment_r32k(to, REWARD)], 0).unwrap();
                let context = SpendContext { network: NET_G2B15, checkpoint: CHECK_G2B15,
                    transaction: intent.intent_id().unwrap(), input, owner: owner.identity() };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                HybridSignedTransaction::new(intent, vec![auth]).unwrap()
            };
            let setup = Instant::now();
            let txs: Vec<_> = inputs.iter().map(|&input| {
                assert!(state.money.maturity.verify_spend(&input, 10101).is_ok());
                make(input, recipient)
            }).collect();
            assert_eq!(txs.len(), TX_COUNT_G2B18);
            println!("G2B18_TX_SETUP_MS={}", setup.elapsed().as_millis());
            let block = signed_block_g2b15(&state, 10101, &txs, &reward);
            let wire = pack_g2b15(&block).unwrap();
            let next = apply_wire_g2b18(&state, &wire, NOW).unwrap();
            let mut corrupt = wire.clone();
            let mid = corrupt.len()/2;
            corrupt[mid] ^= 1;
            transfer(&mut stream, &corrupt, false, &state);
            drop(corrupt);

            // Change the first quantum signature and recompute storage checksum.
            let mut forged = wire.clone();
            let pos = MAGIC_G2B15_STORE.len()+8+MAGIC_G2B15.len()+32+24+4;
            let tx_len = u32::from_be_bytes(forged[pos..pos+4].try_into().unwrap()) as usize;
            forged[pos+4+tx_len-3309] ^= 1;
            let checksum_at = forged.len()-32;
            let checksum = digest_g2b15(&forged[..checksum_at]);
            forged[checksum_at..].copy_from_slice(&checksum);
            assert!(unpack_g2b15(&forged).is_ok());
            transfer(&mut stream, &forged, false, &state);
            drop(forged);

            let start = Instant::now();
            transfer(&mut stream, &wire, true, &next);
            println!("G2B18_TX=10000|BYTES={}|ROUNDTRIP_VALIDATE_US={}", wire.len(), start.elapsed().as_micros());
            transfer(&mut stream, &wire, false, &next);
            for (input, tx) in inputs.iter().zip(&txs) {
                assert!(!next.money.ledger.contains(input));
                assert!(next.money.ledger.contains(&tx.intent().output_records().unwrap()[0].id));
                assert_eq!(tx.intent().fee(), 0);
            }
            stream.write_all(&((FRAME_MAX_G2B18+1) as u32).to_be_bytes()).unwrap();
            stream.read_exact(&mut ack).unwrap();
            assert_eq!(ack, [0]);
            drop(stream);
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() { assert!(status.success()); break; }
                assert!(Instant::now() < deadline, "receiver exit timeout");
                std::thread::sleep(Duration::from_millis(50));
            }
            println!("G2B18_TWO_PROCESSES_TCP_STATE_EQUAL_OK");
        }

        // G2B19: experimental TCP receive path, only in the test module.
        // On any framing error the caller must discard that connection.
        fn read_exact_deadline_g2b19(
            stream: &mut std::net::TcpStream, mut buf: &mut [u8],
            deadline: std::time::Instant,
        ) -> std::io::Result<()> {
            use std::io::{Read, Error, ErrorKind};
            use std::time::Instant;
            while !buf.is_empty() {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Error::new(ErrorKind::TimedOut, "frame deadline"));
                }
                stream.set_read_timeout(Some(left))?;
                match stream.read(buf) {
                    Ok(0) => return Err(Error::new(ErrorKind::UnexpectedEof, "partial frame")),
                    Ok(n) => {
                        if Instant::now() >= deadline {
                            return Err(Error::new(ErrorKind::TimedOut, "frame deadline"));
                        }
                        buf = &mut buf[n..];
                    }
                    Err(e) if matches!(e.kind(), ErrorKind::Interrupted |
                                      ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }

        fn read_frame_g2b19(
            stream: &mut std::net::TcpStream, budget: std::time::Duration,
        ) -> std::io::Result<Vec<u8>> {
            use std::io::{Error, ErrorKind};
            let deadline = std::time::Instant::now().checked_add(budget)
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "deadline overflow"))?;
            let mut size = [0u8; 4];
            read_exact_deadline_g2b19(stream, &mut size, deadline)?;
            let n = u32::from_be_bytes(size) as usize;
            if n == 0 || n > FRAME_MAX_G2B18 {
                return Err(Error::new(ErrorKind::InvalidData, "frame size"));
            }
            // Do not reserve the declared frame size on receipt of its header.
            // Grow only as chunks arrive; requested capacity never exceeds n.
            let mut bytes = Vec::<u8>::new();
            let mut chunk = [0u8; 16384];
            while bytes.len() < n {
                let count = (n - bytes.len()).min(chunk.len());
                read_exact_deadline_g2b19(stream, &mut chunk[..count], deadline)?;
                let required = bytes.len() + count;
                if required > bytes.capacity() {
                    let desired = required.max(bytes.capacity().saturating_mul(2)).min(n);
                    bytes.try_reserve_exact(desired - bytes.len())
                        .map_err(|_| Error::new(ErrorKind::Other, "frame allocation"))?;
                }
                bytes.extend_from_slice(&chunk[..count]);
            }
            if std::time::Instant::now() >= deadline {
                return Err(Error::new(ErrorKind::TimedOut, "frame deadline"));
            }
            Ok(bytes)
        }

        fn pair_g2b19() -> (std::net::TcpStream, std::net::TcpStream) {
            use std::net::{TcpListener, TcpStream};
            use std::time::Duration;
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let sender = TcpStream::connect_timeout(
                &listener.local_addr().unwrap(), Duration::from_secs(5)).unwrap();
            let (receiver, peer) = listener.accept().unwrap();
            assert!(peer.ip().is_loopback());
            sender.set_nodelay(true).unwrap();
            sender.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
            (sender, receiver)
        }

        #[test]
        fn r32b5leg2b19_fragmented_and_consecutive_frames() {
            use std::io::Write;
            use std::time::Duration;
            let (mut sender, mut receiver) = pair_g2b19();
            let payload: Vec<u8> = (0..100_003usize).map(|i| (i % 251) as u8).collect();
            let sent = payload.clone();
            let worker = std::thread::spawn(move || {
                let size = (sent.len() as u32).to_be_bytes();
                for byte in size {
                    sender.write_all(&[byte]).unwrap();
                    std::thread::sleep(Duration::from_millis(5));
                }
                for part in sent.chunks(997) { sender.write_all(part).unwrap(); }
                send_frame_g2b18(&mut sender, b"second frame").unwrap();
            });
            assert_eq!(read_frame_g2b19(&mut receiver, Duration::from_secs(5)).unwrap(), payload);
            assert_eq!(read_frame_g2b19(&mut receiver, Duration::from_secs(5)).unwrap().as_slice(), b"second frame");
            worker.join().unwrap();
            println!("G2B19_FRAGMENTED_AND_CONSECUTIVE_OK");
        }

        #[test]
        fn r32b5leg2b19_invalid_sizes_and_truncation() {
            use std::io::{Write, ErrorKind};
            use std::net::Shutdown;
            use std::time::Duration;
            let budget = Duration::from_secs(5);
            for size in [0u32, (FRAME_MAX_G2B18 + 1) as u32, u32::MAX] {
                let (mut sender, mut receiver) = pair_g2b19();
                sender.write_all(&size.to_be_bytes()).unwrap();
                // Sender stays open; rejection must not require payload or EOF.
                assert_eq!(read_frame_g2b19(&mut receiver, budget).unwrap_err().kind(),
                           ErrorKind::InvalidData);
            }
            println!("G2B19_INVALID_LENGTHS_REJECTED");
            for wire in [vec![0, 0], vec![0, 0, 0, 8, 1, 2, 3]] {
                let (mut sender, mut receiver) = pair_g2b19();
                sender.write_all(&wire).unwrap();
                sender.shutdown(Shutdown::Write).unwrap();
                assert_eq!(read_frame_g2b19(&mut receiver, budget).unwrap_err().kind(),
                           ErrorKind::UnexpectedEof);
            }
            println!("G2B19_TRUNCATED_HEADER_AND_PAYLOAD_REJECTED");
        }

        #[test]
        fn r32b5leg2b19_shared_frame_deadline() {
            use std::io::{Write, ErrorKind};
            use std::time::{Duration, Instant};
            // Timeout with an incomplete header and with a stalled payload.
            for wire in [vec![0], vec![0, 0, 0, 8, 1]] {
                let (mut sender, mut receiver) = pair_g2b19();
                sender.write_all(&wire).unwrap();
                assert_eq!(read_frame_g2b19(&mut receiver, Duration::from_millis(250))
                    .unwrap_err().kind(), ErrorKind::TimedOut);
            }
            // Each byte can arrive within the budget, but a complete frame cannot.
            // The sender never sends more than one byte per 100 ms.
            let (mut sender, mut receiver) = pair_g2b19();
            sender.write_all(&16u32.to_be_bytes()).unwrap();
            let worker = std::thread::spawn(move || {
                for _ in 0..16 {
                    std::thread::sleep(Duration::from_millis(100));
                    if sender.write_all(&[42]).is_err() { break; }
                }
            });
            let start = Instant::now();
            let result = read_frame_g2b19(&mut receiver, Duration::from_millis(500));
            let elapsed = start.elapsed();
            drop(receiver);
            worker.join().unwrap();
            assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
            println!("G2B19_GLOBAL_FRAME_DEADLINE_OK|ELAPSED_MS={}", elapsed.as_millis());
        }

        fn receive_apply_g2b19(
            stream: &mut std::net::TcpStream, state: &mut GuardedSettlement,
            now: u64, budget: std::time::Duration,
        ) -> std::io::Result<()> {
            use std::io::{Error, ErrorKind};
            let bytes = read_frame_g2b19(stream, budget)?;
            let next = apply_wire_g2b18(state, &bytes, now)
                .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid block"))?;
            *state = next;
            Ok(())
        }

        #[test]
        fn r32b5leg2b19_reconnect_preserves_monetary_state() {
            use std::io::{Write, ErrorKind};
            use std::net::Shutdown;
            use std::time::Duration;
            use novbit_quantum_shield::quantum::generate_keys;
            let (public, _) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let reward = payment_r32k(owner, 50 * 100_000_000);
            let mut state = anchor_g2b16();
            let before = state.clone();
            let wire = pack_g2b15(&signed_block_g2b15(&state, 1, &[], &reward)).unwrap();
            let now = 100000 + 2 * 600;
            let expected = apply_wire_g2b18(&before, &wire, now).unwrap();
            let budget = Duration::from_secs(5);

            // A genuine V5 block cut in half must not change any monetary state.
            let (mut sender, mut receiver) = pair_g2b19();
            sender.write_all(&(wire.len() as u32).to_be_bytes()).unwrap();
            sender.write_all(&wire[..wire.len()/2]).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
            assert_eq!(receive_apply_g2b19(&mut receiver, &mut state, now, budget)
                .unwrap_err().kind(), ErrorKind::UnexpectedEof);
            assert_eq!(&state, &before);
            drop(sender);
            drop(receiver);

            // A complete, damaged block must also leave the state untouched.
            let (mut sender, mut receiver) = pair_g2b19();
            let mut damaged = wire.clone();
            let mid = damaged.len()/2;
            damaged[mid] ^= 1;
            send_frame_g2b18(&mut sender, &damaged).unwrap();
            assert_eq!(receive_apply_g2b19(&mut receiver, &mut state, now, budget)
                .unwrap_err().kind(), ErrorKind::InvalidData);
            assert_eq!(&state, &before);
            drop(sender);
            drop(receiver);

            // Same receiving state, fresh connection, valid block accepted exactly once.
            let (mut sender, mut receiver) = pair_g2b19();
            send_frame_g2b18(&mut sender, &wire).unwrap();
            receive_apply_g2b19(&mut receiver, &mut state, now, budget).unwrap();
            assert_eq!(&state, &expected);
            assert_eq!(monetary_fingerprint_g2b16(&state), monetary_fingerprint_g2b16(&expected));
            assert_eq!(state.money.height, 1);
            send_frame_g2b18(&mut sender, &wire).unwrap();
            assert_eq!(receive_apply_g2b19(&mut receiver, &mut state, now, budget)
                .unwrap_err().kind(), ErrorKind::InvalidData);
            assert_eq!(&state, &expected);
            println!("G2B19_RECONNECT_ATOMIC_STATE_AND_REPLAY_OK");
        }

        // NTL-01 / G2B20: test-only local admission experiment.
        // A reservation is NOT a payment, finality, a consensus lock, or a
        // spendable output. Independent nodes may reserve conflicting intents.
        const NTL_MAX_G2B20: usize = 64;
        const NTL_NOW_G2B20: u64 = 100000 + 104 * 600;

        #[derive(Debug, PartialEq, Eq)]
        enum NtlErrorG2B20 {
            Stale,
            Full,
            Conflict,
            Invalid,
            FeePolicy,
        }

        // Intents are identified by their canonical IDs, not user labels.
        // Only IDs are retained here, not a durable transaction queue.
        struct NtlLocalG2B20 {
            anchor: Id,
            limit: usize,
            pending: std::collections::BTreeMap<Id, (Vec<Id>, Vec<Id>)>,
        }

        impl NtlLocalG2B20 {
            fn new(state: &GuardedSettlement, limit: usize) -> Self {
                assert!(limit > 0 && limit <= NTL_MAX_G2B20);
                Self {
                    anchor: monetary_fingerprint_g2b16(state), limit,
                    pending: std::collections::BTreeMap::new(),
                }
            }

            fn admit(&mut self, state: &GuardedSettlement, tx: &HybridSignedTransaction)
                -> Result<Id, NtlErrorG2B20>
            {
                use self::NtlErrorG2B20::*;
                if self.anchor != monetary_fingerprint_g2b16(state) { return Err(Stale); }
                if tx.intent().fee() != 0 { return Err(FeePolicy); }
                let id = tx.intent().intent_id().map_err(|_| Invalid)?;
                let inputs = tx.intent().inputs();
                let outputs: Vec<Id> = tx.intent().output_records()
                    .map_err(|_| Invalid)?.iter().map(|record| record.id).collect();
                if self.pending.contains_key(&id) { return Err(Conflict); }
                if self.pending.len() >= self.limit { return Err(Full); }
                for (reserved_inputs, reserved_outputs) in self.pending.values() {
                    if inputs.iter().any(|i| reserved_inputs.contains(i)) ||
                       outputs.iter().any(|o| reserved_outputs.contains(o)) {
                        return Err(Conflict);
                    }
                }
                let height = state.money.height.checked_add(1).ok_or(Invalid)?;
                for input in inputs {
                    state.money.maturity.verify_spend(input, height).map_err(|_| Invalid)?;
                }
                // Validate on a disposable ledger clone with the original
                // authorization, network, balance, proof and known-output rules.
                let mut candidate = state.money.ledger.clone();
                candidate.apply(tx).map_err(|_| Invalid)?;
                // Admission does not mutate the real ledger or mint outputs.
                self.pending.insert(id, (inputs.to_vec(), outputs));
                Ok(id)
            }

            // Fail closed on ANY anchor change, including a reorganization.
            // Re-admission is explicit; nothing is automatically finalized.
            fn rebase(&mut self, state: &GuardedSettlement) -> bool {
                let next = monetary_fingerprint_g2b16(state);
                if self.anchor == next { return false; }
                self.pending.clear();
                self.anchor = next;
                true
            }
        }

        struct NtlFixtureG2B20 {
            state: GuardedSettlement,
            reward: HybridPaymentOutput,
            txs: Vec<HybridSignedTransaction>,
            conflict: HybridSignedTransaction,
            immature: HybridSignedTransaction,
            wrong_network: HybridSignedTransaction,
        }

        fn ntl_fixture_g2b20() -> NtlFixtureG2B20 {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            const REWARD: u64 = 50 * 100_000_000;
            let (public, secret) = generate_keys().unwrap();
            let owner = HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public, _) = generate_keys().unwrap();
            let recipient = HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner, recipient);
            let reward = payment_r32k(owner, REWARD);
            let mut state = anchor_g2b16();
            let mut inputs = Vec::new();
            for height in 1..=101 {
                let b = signed_block_g2b15(&state, height, &[], &reward);
                if height <= 2 || height == 101 { inputs.push(b.reward.as_ref().unwrap().0); }
                let wire = pack_g2b15(&b).unwrap();
                state = apply_wire_g2b18(&state, &wire, NTL_NOW_G2B20).unwrap();
            }
            assert_eq!(state.money.height, 101);
            let make = |input: Id, to: HybridOwner, net: Id| {
                let intent = HybridIntent::new(net, CHECK_G2B15, vec![input],
                    vec![payment_r32k(to, REWARD)], 0).unwrap();
                let context = SpendContext { network: net, checkpoint: CHECK_G2B15,
                    transaction: intent.intent_id().unwrap(), input, owner: owner.identity() };
                let auth = authorize_spend(&context, &public, &secret).unwrap();
                HybridSignedTransaction::new(intent, vec![auth]).unwrap()
            };
            NtlFixtureG2B20 {
                state, reward,
                txs: vec![make(inputs[0], recipient, NET_G2B15),
                          make(inputs[1], recipient, NET_G2B15)],
                conflict: make(inputs[0], owner, NET_G2B15),
                immature: make(inputs[2], recipient, NET_G2B15),
                wrong_network: make(inputs[0], recipient, [99;32]),
            }
        }

        #[test]
        fn r32b5leg2b20_ntl_admission_and_local_conflicts() {
            let f = ntl_fixture_g2b20();
            let old = f.state.clone();
            let mut pool = NtlLocalG2B20::new(&f.state, 2);
            let id = pool.admit(&f.state, &f.txs[0]).unwrap();
            assert_eq!(id, f.txs[0].intent().intent_id().unwrap());
            assert_ne!(id, f.conflict.intent().intent_id().unwrap());
            assert_eq!(pool.admit(&f.state, &f.txs[0]), Err(NtlErrorG2B20::Conflict));
            assert_eq!(pool.admit(&f.state, &f.conflict), Err(NtlErrorG2B20::Conflict));
            assert!(pool.admit(&f.state, &f.txs[1]).is_ok());
            assert_eq!(pool.pending.len(), 2);
            for tx in &f.txs {
                for input in tx.intent().inputs() { assert!(f.state.money.ledger.contains(input)); }
                for output in tx.intent().output_records().unwrap() {
                    assert!(!f.state.money.ledger.contains(&output.id));
                }
            }
            assert_eq!(&f.state, &old);
            println!("G2B20_NTL_LOCAL_ADMISSION_NO_SETTLEMENT_OK");
        }

        #[test]
        fn r32b5leg2b20_ntl_invalid_tx_and_limit() {
            let f = ntl_fixture_g2b20();
            let old = f.state.clone();
            let mut pool = NtlLocalG2B20::new(&f.state, 1);
            assert_eq!(pool.admit(&f.state, &f.immature), Err(NtlErrorG2B20::Invalid));
            assert_eq!(pool.admit(&f.state, &f.wrong_network), Err(NtlErrorG2B20::Invalid));

            // Same proven G2B18 fixture: alter the quantum signature and keep
            // the storage checksum valid, so authorization itself is tested.
            let block = signed_block_g2b15(&f.state, 102, &f.txs, &f.reward);
            let mut forged = pack_g2b15(&block).unwrap();
            let pos = MAGIC_G2B15_STORE.len()+8+MAGIC_G2B15.len()+32+24+4;
            let tx_len = u32::from_be_bytes(forged[pos..pos+4].try_into().unwrap()) as usize;
            forged[pos+4+tx_len-3309] ^= 1;
            let checksum_at = forged.len()-32;
            let checksum = digest_g2b15(&forged[..checksum_at]);
            forged[checksum_at..].copy_from_slice(&checksum);
            let decoded = unpack_g2b15(&forged).unwrap();
            assert_eq!(pool.admit(&f.state, &decoded.transactions[0]), Err(NtlErrorG2B20::Invalid));
            assert!(pool.pending.is_empty());
            assert!(pool.admit(&f.state, &f.txs[0]).is_ok());
            assert_eq!(pool.admit(&f.state, &f.txs[1]), Err(NtlErrorG2B20::Full));
            assert_eq!(pool.pending.len(), 1);
            assert_eq!(&f.state, &old);
            println!("G2B20_NTL_INVALID_AND_CAPACITY_REJECTED");
        }

        #[test]
        fn r32b5leg2b20_ntl_canonical_settlement_and_rebase() {
            let f = ntl_fixture_g2b20();
            let old = f.state.clone();
            let mut pool = NtlLocalG2B20::new(&f.state, 2);
            assert!(pool.admit(&f.state, &f.txs[0]).is_ok());
            assert!(pool.admit(&f.state, &f.txs[1]).is_ok());
            assert!(!pool.rebase(&f.state));
            assert_eq!(pool.pending.len(), 2);
            let block = signed_block_g2b15(&f.state, 102, std::slice::from_ref(&f.txs[0]), &f.reward);
            let wire = pack_g2b15(&block).unwrap();
            let next = apply_wire_g2b18(&f.state, &wire, NTL_NOW_G2B20).unwrap();
            assert_eq!(pool.admit(&next, &f.txs[1]), Err(NtlErrorG2B20::Stale));
            assert_eq!(pool.pending.len(), 2);
            assert!(pool.rebase(&next));
            assert!(pool.pending.is_empty());
            assert_eq!(pool.admit(&next, &f.txs[0]), Err(NtlErrorG2B20::Invalid));
            assert!(pool.admit(&next, &f.txs[1]).is_ok());
            assert_eq!(&f.state, &old);
            for output in f.txs[0].intent().output_records().unwrap() {
                assert!(next.money.ledger.contains(&output.id));
            }
            println!("G2B20_NTL_CANONICAL_SETTLEMENT_REBASE_OK");
        }

        #[test]
        fn r32b5leg2b20_ntl_independent_pools_not_finality() {
            let f = ntl_fixture_g2b20();
            let old = f.state.clone();
            let mut a = NtlLocalG2B20::new(&f.state, 2);
            let mut b = NtlLocalG2B20::new(&f.state, 2);
            let id_a = a.admit(&f.state, &f.txs[0]).unwrap();
            let id_b = b.admit(&f.state, &f.conflict).unwrap();
            assert_ne!(id_a, id_b);
            // Each conflicting spend can be valid in isolation.
            let block_a = signed_block_g2b15(&f.state, 102, std::slice::from_ref(&f.txs[0]), &f.reward);
            let block_b = signed_block_g2b15(&f.state, 102, std::slice::from_ref(&f.conflict), &f.reward);
            let next_a = apply_wire_g2b18(&f.state, &pack_g2b15(&block_a).unwrap(), NTL_NOW_G2B20).unwrap();
            let next_b = apply_wire_g2b18(&f.state, &pack_g2b15(&block_b).unwrap(), NTL_NOW_G2B20).unwrap();
            assert_ne!(monetary_fingerprint_g2b16(&next_a), monetary_fingerprint_g2b16(&next_b));
            assert_eq!(&f.state, &old);
            // A local receipt MUST NOT be treated as globally irreversible.
            assert!(b.rebase(&next_a));
            assert_eq!(b.admit(&next_a, &f.conflict), Err(NtlErrorG2B20::Invalid));
            assert!(b.pending.is_empty());
            println!("G2B20_NTL_INDEPENDENT_CONFLICT_NO_FINALITY_OK");
        }

        // G2B21 / NTL-02: portable, re-verifiable test evidence.
        // This envelope is NOT a node attestation, a finality certificate,
        // a consensus checkpoint, or evidence that admission happened earlier.
        // Its checksum detects corruption, not malicious authorship.
        // The verifier must independently possess a validated monetary state.
        const NTL_MAGIC_G2B21: &[u8] = b"NOVBIT/TEST/NTL/RECEIPT/V1";
        const NTL_HEADER_G2B21: usize = NTL_MAGIC_G2B21.len() + 32 + 32 + 4;

        #[derive(Debug, PartialEq, Eq)]
        enum NtlReceiptErrorG2B21 {
            Format,
            Stale,
            Invalid,
            NoConflict,
        }

        // Canonical intent ID + state fingerprint + signed transaction.
        // The anchor is an unsigned context label; never trust its provenance.
        fn ntl_envelope_g2b21(anchor: Id, id: Id, payload: &[u8])
            -> Result<Vec<u8>, NtlReceiptErrorG2B21>
        {
            use self::NtlReceiptErrorG2B21::Format;
            if payload.is_empty() || payload.len() > MAX_TX_BYTES_R32LC {
                return Err(Format);
            }
            let len = u32::try_from(payload.len()).map_err(|_| Format)?;
            let mut out = NTL_MAGIC_G2B21.to_vec();
            out.extend_from_slice(&anchor);
            out.extend_from_slice(&id);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(payload);
            let sum = ntl_digest_g2b21(&out);
            out.extend_from_slice(&sum);
            Ok(out)
        }

        fn ntl_digest_g2b21(bytes: &[u8]) -> Id {
            let mut h = sha2::Sha256::new();
            h.update(b"NOVBIT/TEST/NTL/RECEIPT/CHECKSUM/V1");
            h.update(bytes);
            h.finalize().into()
        }

        fn ntl_issue_g2b21(state: &GuardedSettlement, tx: &HybridSignedTransaction)
            -> Result<Vec<u8>, NtlReceiptErrorG2B21>
        {
            use self::NtlReceiptErrorG2B21::Invalid;
            let mut pool = NtlLocalG2B20::new(state, 1);
            let id = pool.admit(state, tx).map_err(|_| Invalid)?;
            let bytes = tx.canonical_bytes().map_err(|_| Invalid)?;
            ntl_envelope_g2b21(monetary_fingerprint_g2b16(state), id, &bytes)
        }

        fn ntl_verify_g2b21(state: &GuardedSettlement, bytes: &[u8])
            -> Result<HybridSignedTransaction, NtlReceiptErrorG2B21>
        {
            use self::NtlReceiptErrorG2B21::*;
            if bytes.len() < NTL_HEADER_G2B21 + 32
                || bytes.len() > NTL_HEADER_G2B21 + MAX_TX_BYTES_R32LC + 32
                || !bytes.starts_with(NTL_MAGIC_G2B21)
            { return Err(Format); }
            let offset = NTL_MAGIC_G2B21.len();
            let anchor: Id = bytes[offset..offset+32].try_into().map_err(|_| Format)?;
            let id: Id = bytes[offset+32..offset+64].try_into().map_err(|_| Format)?;
            let len = u32::from_be_bytes(
                bytes[offset+64..offset+68].try_into().map_err(|_| Format)?
            ) as usize;
            if len == 0 || len > MAX_TX_BYTES_R32LC { return Err(Format); }
            let end = NTL_HEADER_G2B21.checked_add(len).ok_or(Format)?;
            if end.checked_add(32) != Some(bytes.len()) { return Err(Format); }
            if &ntl_digest_g2b21(&bytes[..end])[..] != &bytes[end..] { return Err(Format); }
            if anchor != monetary_fingerprint_g2b16(state) { return Err(Stale); }
            let tx = HybridSignedTransaction::decode_canonical_r32lb(
                &bytes[NTL_HEADER_G2B21..end]
            ).map_err(|_| Invalid)?;
            let canonical = tx.canonical_bytes().map_err(|_| Invalid)?;
            if canonical.as_slice() != &bytes[NTL_HEADER_G2B21..end] { return Err(Invalid); }
            if tx.intent().intent_id().map_err(|_| Invalid)? != id { return Err(Invalid); }
            let mut pool = NtlLocalG2B20::new(state, 1);
            if pool.admit(state, &tx).map_err(|_| Invalid)? != id { return Err(Invalid); }
            // Success means independently prevalidated for this state only.
            Ok(tx)
        }

        // Two independently valid, distinct spending intents sharing an input.
        // This proves a conflict relative to the supplied state, NOT the winner.
        fn ntl_conflict_g2b21(state: &GuardedSettlement, a: &[u8], b: &[u8])
            -> Result<Vec<Id>, NtlReceiptErrorG2B21>
        {
            use self::NtlReceiptErrorG2B21::*;
            let a = ntl_verify_g2b21(state, a)?;
            let b = ntl_verify_g2b21(state, b)?;
            if a.intent().intent_id().map_err(|_| Invalid)?
                == b.intent().intent_id().map_err(|_| Invalid)?
            { return Err(NoConflict); }
            let mut shared: Vec<Id> = a.intent().inputs().iter()
                .filter(|input| b.intent().inputs().contains(*input))
                .copied().collect();
            shared.sort();
            shared.dedup();
            if shared.is_empty() { return Err(NoConflict); }
            Ok(shared)
        }

        #[test]
        fn r32b5leg2b21_ntl_portable_revalidation() {
            let f = ntl_fixture_g2b20();
            let old = f.state.clone();
            let receipt = ntl_issue_g2b21(&f.state, &f.txs[0]).unwrap();
            assert_eq!(receipt, ntl_issue_g2b21(&f.state, &f.txs[0]).unwrap());
            // Import into a separate verifier with no originating pool.
            let restored = receipt.to_vec();
            let verifier = f.state.clone();
            let decoded = ntl_verify_g2b21(&verifier, &restored).unwrap();
            assert_eq!(decoded.canonical_bytes().unwrap(), f.txs[0].canonical_bytes().unwrap());
            assert_eq!(&verifier, &old);
            assert_eq!(&f.state, &old);
            for input in decoded.intent().inputs() { assert!(verifier.money.ledger.contains(input)); }
            for output in decoded.intent().output_records().unwrap() {
                assert!(!verifier.money.ledger.contains(&output.id));
            }
            println!("G2B21_NTL_PORTABLE_REVALIDATION_NO_SETTLEMENT_OK");
        }

        #[test]
        fn r32b5leg2b21_ntl_corruption_and_bounds() {
            use self::NtlReceiptErrorG2B21::Format;
            let f = ntl_fixture_g2b20();
            let receipt = ntl_issue_g2b21(&f.state, &f.txs[0]).unwrap();
            for len in [0, NTL_HEADER_G2B21-1, receipt.len()-1] {
                assert_eq!(ntl_verify_g2b21(&f.state, &receipt[..len]).err(), Some(Format));
            }
            let mut extra = receipt.clone();
            extra.push(0);
            assert_eq!(ntl_verify_g2b21(&f.state, &extra).err(), Some(Format));
            let mut bad = receipt.clone();
            bad[NTL_HEADER_G2B21] ^= 1;
            assert_eq!(ntl_verify_g2b21(&f.state, &bad).err(), Some(Format));
            let mut oversized = receipt.clone();
            oversized[NTL_HEADER_G2B21-4..NTL_HEADER_G2B21]
                .copy_from_slice(&u32::MAX.to_be_bytes());
            assert_eq!(ntl_verify_g2b21(&f.state, &oversized).err(), Some(Format));
            let mut bad_magic = receipt;
            bad_magic[0] ^= 1;
            assert_eq!(ntl_verify_g2b21(&f.state, &bad_magic).err(), Some(Format));
            println!("G2B21_NTL_CORRUPTION_AND_BOUNDS_OK");
        }

        #[test]
        fn r32b5leg2b21_ntl_forged_evidence() {
            use self::NtlReceiptErrorG2B21::Invalid;
            let f = ntl_fixture_g2b20();
            let anchor = monetary_fingerprint_g2b16(&f.state);
            let id = f.txs[0].intent().intent_id().unwrap();
            let mut forged = f.txs[0].canonical_bytes().unwrap();
            // Same signature-byte tamper as the validated G2B20 fixture.
            let at = forged.len()-3309;
            forged[at] ^= 1;
            let envelope = ntl_envelope_g2b21(anchor, id, &forged).unwrap();
            assert_eq!(ntl_verify_g2b21(&f.state, &envelope).err(), Some(Invalid));
            let valid = f.txs[0].canonical_bytes().unwrap();
            let mut wrong_id = id;
            wrong_id[0] ^= 1;
            let wrong = ntl_envelope_g2b21(anchor, wrong_id, &valid).unwrap();
            assert_eq!(ntl_verify_g2b21(&f.state, &wrong).err(), Some(Invalid));
            for tx in [&f.wrong_network, &f.immature] {
                let packet = ntl_envelope_g2b21(anchor, tx.intent().intent_id().unwrap(),
                    &tx.canonical_bytes().unwrap()).unwrap();
                assert_eq!(ntl_verify_g2b21(&f.state, &packet).err(), Some(Invalid));
            }
            println!("G2B21_NTL_FORGED_EVIDENCE_REJECTED_OK");
        }

        #[test]
        fn r32b5leg2b21_ntl_stale_and_recheck() {
            use self::NtlReceiptErrorG2B21::{Stale, Invalid};
            let f = ntl_fixture_g2b20();
            let a = ntl_issue_g2b21(&f.state, &f.txs[0]).unwrap();
            let b = ntl_issue_g2b21(&f.state, &f.txs[1]).unwrap();
            let block = signed_block_g2b15(&f.state, 102, std::slice::from_ref(&f.txs[0]), &f.reward);
            let next = apply_wire_g2b18(&f.state, &pack_g2b15(&block).unwrap(), NTL_NOW_G2B20).unwrap();
            assert_eq!(ntl_verify_g2b21(&next, &a).err(), Some(Stale));
            assert_eq!(ntl_verify_g2b21(&next, &b).err(), Some(Stale));
            assert_eq!(ntl_issue_g2b21(&next, &f.txs[0]).err(), Some(Invalid));
            // An attacker can relabel and rechecksum, but not revive a spent input.
            let relabel = ntl_envelope_g2b21(monetary_fingerprint_g2b16(&next),
                f.txs[0].intent().intent_id().unwrap(), &f.txs[0].canonical_bytes().unwrap()).unwrap();
            assert_eq!(ntl_verify_g2b21(&next, &relabel).err(), Some(Invalid));
            let renewed = ntl_issue_g2b21(&next, &f.txs[1]).unwrap();
            assert_ne!(b, renewed);
            assert!(ntl_verify_g2b21(&next, &renewed).is_ok());
            println!("G2B21_NTL_STALE_AND_RECHECK_OK");
        }

        #[test]
        fn r32b5leg2b21_ntl_conflict_not_finality() {
            use self::NtlReceiptErrorG2B21::{NoConflict, Stale};
            let f = ntl_fixture_g2b20();
            let old = f.state.clone();
            let a = ntl_issue_g2b21(&f.state, &f.txs[0]).unwrap();
            let b = ntl_issue_g2b21(&f.state, &f.conflict).unwrap();
            let c = ntl_issue_g2b21(&f.state, &f.txs[1]).unwrap();
            let shared = ntl_conflict_g2b21(&f.state, &a, &b).unwrap();
            assert_eq!(shared, f.txs[0].intent().inputs().to_vec());
            assert_eq!(shared, ntl_conflict_g2b21(&f.state, &b, &a).unwrap());
            assert_eq!(ntl_conflict_g2b21(&f.state, &a, &a), Err(NoConflict));
            assert_eq!(ntl_conflict_g2b21(&f.state, &a, &c), Err(NoConflict));
            let block = signed_block_g2b15(&f.state, 102, std::slice::from_ref(&f.conflict), &f.reward);
            let next = apply_wire_g2b18(&f.state, &pack_g2b15(&block).unwrap(), NTL_NOW_G2B20).unwrap();
            assert_eq!(ntl_conflict_g2b21(&next, &a, &b), Err(Stale));
            assert_eq!(&f.state, &old);
            println!("G2B21_NTL_CONFLICT_EVIDENCE_NO_FINALITY_OK");
        }

        // NTL-03 / G2B22: test-only bounded local inbox and two-process TCP
        // exchange. No consensus, no public relay, no privacy claim.
        const NTL_LIMIT_G2B22: usize = 2;
        const NTL_FRAME_G2B22: usize = NTL_HEADER_G2B21 + MAX_TX_BYTES_R32LC + 32;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(u8)]
        enum NtlDecisionG2B22 { Accepted=1, Duplicate=2, Conflict=3, Full=4, Invalid=5, Stale=6 }

        struct NtlInboxG2B22 {
            anchor: Id,
            entries: std::collections::BTreeMap<Id, (Vec<Id>, Vec<u8>)>,
        }

        impl NtlInboxG2B22 {
            fn new(state: &GuardedSettlement) -> Self {
                Self { anchor: monetary_fingerprint_g2b16(state), entries: Default::default() }
            }

            fn submit(&mut self, state: &GuardedSettlement, bytes: &[u8]) -> NtlDecisionG2B22 {
                use self::NtlDecisionG2B22::*;
                if self.anchor != monetary_fingerprint_g2b16(state) { return Stale; }
                let tx = match ntl_verify_g2b21(state, bytes) {
                    Ok(tx) => tx,
                    Err(NtlReceiptErrorG2B21::Stale) => return Stale,
                    Err(_) => return Invalid,
                };
                let id = match tx.intent().intent_id() {
                    Ok(id) => id, Err(_) => return Invalid,
                };
                if self.entries.contains_key(&id) { return Duplicate; }
                let inputs = tx.intent().inputs();
                if self.entries.values().any(|(old,_)| inputs.iter().any(|i| old.contains(i))) {
                    return Conflict;
                }
                if self.entries.len() >= NTL_LIMIT_G2B22 { return Full; }
                self.entries.insert(id,(inputs.to_vec(), bytes.to_vec()));
                Accepted
            }

            fn rebase(&mut self, state: &GuardedSettlement) {
                let next = monetary_fingerprint_g2b16(state);
                if self.anchor != next {
                    self.entries.clear();
                    self.anchor = next;
                }
            }
        }

        // Separate framing limit for NTL; reject the length before allocation.
        fn ntl_read_g2b22(stream: &mut std::net::TcpStream, limit: usize)
            -> std::io::Result<Vec<u8>>
        {
            use std::io::{Error, ErrorKind};
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut size = [0u8;4];
            read_exact_deadline_g2b19(stream, &mut size, deadline)?;
            let n = u32::from_be_bytes(size) as usize;
            if n == 0 || n > limit {
                return Err(Error::new(ErrorKind::InvalidData, "NTL frame length"));
            }
            let mut data = Vec::new();
            let mut chunk = [0u8;16384];
            while data.len() < n {
                let count = (n-data.len()).min(chunk.len());
                read_exact_deadline_g2b19(stream, &mut chunk[..count], deadline)?;
                data.try_reserve_exact(count)
                    .map_err(|_| Error::new(ErrorKind::Other,"NTL allocation"))?;
                data.extend_from_slice(&chunk[..count]);
            }
            Ok(data)
        }

        #[test]
        fn r32b5leg2b22_ntl_inbox_and_conflict() {
            use self::NtlDecisionG2B22::*;
            let f = ntl_fixture_g2b20();
            let before = f.state.clone();
            let a = ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b = ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let c = ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let mut inbox = NtlInboxG2B22::new(&f.state);
            assert_eq!(inbox.submit(&f.state,&a),Accepted);
            assert_eq!(inbox.submit(&f.state,&a),Duplicate);
            assert_eq!(inbox.submit(&f.state,&b),Conflict);
            let id = f.txs[0].intent().intent_id().unwrap();
            let saved = &inbox.entries.get(&id).unwrap().1;
            assert_eq!(ntl_conflict_g2b21(&f.state,saved,&b).unwrap(),
                f.txs[0].intent().inputs().to_vec());
            assert_eq!(inbox.submit(&f.state,&c),Accepted);
            assert_eq!(inbox.entries.len(),NTL_LIMIT_G2B22);
            let mut corrupt = b.clone();
            corrupt[0] ^= 1;
            assert_eq!(inbox.submit(&f.state,&corrupt),Invalid);
            assert_eq!(&f.state,&before);
            println!("G2B22_NTL_INBOX_CONFLICT_REPLAY_NO_MUTATION_OK");
        }

        #[test]
        fn r32b5leg2b22_ntl_rebase_and_frame_limit() {
            use self::NtlDecisionG2B22::*;
            use std::io::{Write, ErrorKind};
            let f = ntl_fixture_g2b20();
            let a = ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b = ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let mut inbox = NtlInboxG2B22::new(&f.state);
            assert_eq!(inbox.submit(&f.state,&a),Accepted);
            let block = signed_block_g2b15(&f.state,102,std::slice::from_ref(&f.txs[0]),&f.reward);
            let next = apply_wire_g2b18(&f.state,&pack_g2b15(&block).unwrap(),NTL_NOW_G2B20).unwrap();
            assert_eq!(inbox.submit(&next,&b),Stale);
            inbox.rebase(&next);
            assert!(inbox.entries.is_empty());
            assert_eq!(inbox.submit(&next,&a),Stale);
            let renewed = ntl_issue_g2b21(&next,&f.txs[1]).unwrap();
            assert_eq!(inbox.submit(&next,&renewed),Accepted);
            let (mut send,mut receive) = pair_g2b19();
            send.write_all(&u32::MAX.to_be_bytes()).unwrap();
            assert_eq!(ntl_read_g2b22(&mut receive,NTL_FRAME_G2B22).unwrap_err().kind(),ErrorKind::InvalidData);
            drop(receive);
            let (mut send,mut receive) = pair_g2b19();
            send.write_all(&[0,0,0,8,1,2]).unwrap();
            send.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(ntl_read_g2b22(&mut receive,NTL_FRAME_G2B22).unwrap_err().kind(),ErrorKind::UnexpectedEof);
            println!("G2B22_NTL_REBASE_TRUNCATION_AND_BOUNDS_OK");
        }

        // Child has no private key. It independently reconstructs its state
        // from the test genesis via 102 validated reward blocks.
        #[test]
        fn r32b5leg2b22_ntl_receipt_worker() {
            use std::io::Write;
            let root = match std::env::var_os("NOVBIT_G2B22_ROOT") {
                Some(p) => std::path::PathBuf::from(p),
                None => return,
            };
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            write_new_r32leg2a(&root.join("port.test"),
                listener.local_addr().unwrap().port().to_string().as_bytes());
            write_new_r32leg2a(&root.join("ready.test"),b"READY");
            let (mut stream,peer) = listener.accept().unwrap();
            assert!(peer.ip().is_loopback());
            stream.set_write_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            stream.set_nodelay(true).unwrap();
            let mut state = anchor_g2b16();
            stream.write_all(&std::process::id().to_be_bytes()).unwrap();
            for _ in 0..102 {
                let wire = ntl_read_g2b22(&mut stream,FRAME_MAX_G2B18).unwrap();
                state = apply_wire_g2b18(&state,&wire,NTL_NOW_G2B20).unwrap();
                stream.write_all(&[1]).unwrap();
            }
            let before = state.clone();
            stream.write_all(&monetary_fingerprint_g2b16(&state)).unwrap();
            let mut inbox = NtlInboxG2B22::new(&state);
            use self::NtlDecisionG2B22::*;
            for expected in [Accepted,Duplicate,Invalid,Conflict,Accepted,Full,Conflict] {
                let receipt = ntl_read_g2b22(&mut stream,NTL_FRAME_G2B22).unwrap();
                let result = inbox.submit(&state,&receipt);
                assert_eq!(result,expected);
                assert_eq!(&state,&before);
                stream.write_all(&[result as u8]).unwrap();
                stream.write_all(&monetary_fingerprint_g2b16(&state)).unwrap();
            }
            assert_eq!(inbox.entries.len(),NTL_LIMIT_G2B22);
            println!("G2B22_NTL_WORKER_STATE_UNCHANGED_OK");
        }

        #[test]
        fn r32b5leg2b22_ntl_two_process_exchange() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext, authorize_spend};
            use std::process::{Child,Command};
            use std::time::{Duration,Instant};
            struct Worker(Child);
            impl Drop for Worker {
                fn drop(&mut self) { let _=self.0.kill(); let _=self.0.wait(); }
            }
            let dir = TempStoreR32LD::new();
            let root = &dir.0;
            let mut child = Worker(Command::new(std::env::current_exe().unwrap())
                .arg("r32b5leg2b22_ntl_receipt_worker")
                .arg("--nocapture").arg("--test-threads=1")
                .env("NOVBIT_G2B22_ROOT",root).spawn().unwrap());
            let deadline = Instant::now()+Duration::from_secs(30);
            while std::fs::read(root.join("ready.test")).ok().as_deref()!=Some(b"READY".as_slice()) {
                assert!(Instant::now()<deadline,"worker startup timeout");
                assert!(child.0.try_wait().unwrap().is_none(),"worker exited");
                std::thread::sleep(Duration::from_millis(50));
            }
            let port = std::fs::read_to_string(root.join("port.test")).unwrap().parse::<u16>().unwrap();
            let addr = std::net::SocketAddr::from(([127,0,0,1],port));
            let mut stream = std::net::TcpStream::connect_timeout(&addr,Duration::from_secs(10)).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
            stream.set_nodelay(true).unwrap();
            let mut pid = [0u8;4];
            read_exact_deadline_g2b19(&mut stream,&mut pid,Instant::now()+Duration::from_secs(10)).unwrap();
            assert_eq!(u32::from_be_bytes(pid),child.0.id());
            assert_ne!(u32::from_be_bytes(pid),std::process::id());

            const REWARD:u64 = 50*100_000_000;
            let (public,secret)=generate_keys().unwrap();
            let owner=HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public,_)=generate_keys().unwrap();
            let recipient=HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner,recipient);
            let reward=payment_r32k(owner,REWARD);
            let mut state=anchor_g2b16();
            let mut inputs=Vec::new();
            for height in 1..=102 {
                let block=signed_block_g2b15(&state,height,&[],&reward);
                if height<=3 { inputs.push(block.reward.as_ref().unwrap().0); }
                let wire=pack_g2b15(&block).unwrap();
                state=apply_wire_g2b18(&state,&wire,NTL_NOW_G2B20).unwrap();
                send_frame_g2b18(&mut stream,&wire).unwrap();
                let mut ack=[0u8;1];
                read_exact_deadline_g2b19(&mut stream,&mut ack,Instant::now()+Duration::from_secs(10)).unwrap();
                assert_eq!(ack,[1]);
            }
            let anchor=monetary_fingerprint_g2b16(&state);
            let mut remote=[0u8;32];
            read_exact_deadline_g2b19(&mut stream,&mut remote,Instant::now()+Duration::from_secs(10)).unwrap();
            assert_eq!(remote,anchor);
            let make=|input:Id,to:HybridOwner| {
                let intent=HybridIntent::new(NET_G2B15,CHECK_G2B15,vec![input],
                    vec![payment_r32k(to,REWARD)],0).unwrap();
                let context=SpendContext {network:NET_G2B15,checkpoint:CHECK_G2B15,
                    transaction:intent.intent_id().unwrap(),input,owner:owner.identity()};
                let auth=authorize_spend(&context,&public,&secret).unwrap();
                let tx=HybridSignedTransaction::new(intent,vec![auth]).unwrap();
                ntl_issue_g2b21(&state,&tx).unwrap()
            };
            let a=make(inputs[0],recipient);
            let b=make(inputs[0],owner);
            let c=make(inputs[1],recipient);
            let d=make(inputs[2],recipient);
            let mut bad=b.clone(); bad[0]^=1;
            use self::NtlDecisionG2B22::*;
            for (bytes,expected) in [(&a,Accepted),(&a,Duplicate),(&bad,Invalid),
                (&b,Conflict),(&c,Accepted),(&d,Full),(&b,Conflict)] {
                send_frame_g2b18(&mut stream,bytes).unwrap();
                let mut ack=[0u8;1];
                read_exact_deadline_g2b19(&mut stream,&mut ack,Instant::now()+Duration::from_secs(10)).unwrap();
                assert_eq!(ack,[expected as u8]);
                read_exact_deadline_g2b19(&mut stream,&mut remote,Instant::now()+Duration::from_secs(10)).unwrap();
                assert_eq!(remote,anchor);
            }
            drop(stream);
            let deadline=Instant::now()+Duration::from_secs(30);
            loop {
                if let Some(status)=child.0.try_wait().unwrap() { assert!(status.success());break; }
                assert!(Instant::now()<deadline,"worker exit timeout");
                std::thread::sleep(Duration::from_millis(50));
            }
            assert_eq!(monetary_fingerprint_g2b16(&state),anchor);
            println!("G2B22_NTL_TWO_PROCESS_CONFLICT_CAPACITY_OK");
        }

        // NTL-04 / G2B23: experimental restart recovery of a bounded
        // inbox, not a monetary checkpoint or proof of finality.
        // Snapshot bytes contain signed receipts, not wallet secret keys.
        // No claim of power-loss durability or resistance to local deletion.
        const NTL_SNAP_MAGIC_G2B23: &[u8] = b"NOVBIT/TEST/NTL/INBOX/V1";
        const NTL_SNAP_HEADER_G2B23: usize = NTL_SNAP_MAGIC_G2B23.len()+32+4;
        const NTL_SNAP_MAX_G2B23: usize =
            NTL_SNAP_HEADER_G2B23+NTL_LIMIT_G2B22*(4+NTL_FRAME_G2B22)+32;

        #[derive(Debug,PartialEq,Eq)]
        enum NtlRestoreErrorG2B23 { Format, Stale, Invalid, Io }

        fn ntl_snapshot_hash_g2b23(bytes:&[u8])->Id {
            let mut h=sha2::Sha256::new();
            h.update(b"NOVBIT/TEST/NTL/INBOX/CHECKSUM/V1");
            h.update(bytes);
            h.finalize().into()
        }

        // Entries are ordered by canonical intent ID in the BTreeMap.
        fn ntl_snapshot_g2b23(inbox:&NtlInboxG2B22)->Result<Vec<u8>,NtlRestoreErrorG2B23> {
            use self::NtlRestoreErrorG2B23::Format;
            if inbox.entries.len()>NTL_LIMIT_G2B22 {return Err(Format);}
            let mut out=NTL_SNAP_MAGIC_G2B23.to_vec();
            out.extend_from_slice(&inbox.anchor);
            out.extend_from_slice(&(inbox.entries.len() as u32).to_be_bytes());
            for (_,receipt) in inbox.entries.values() {
                if receipt.is_empty() || receipt.len()>NTL_FRAME_G2B22 {return Err(Format);}
                let len=u32::try_from(receipt.len()).map_err(|_|Format)?;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(receipt);
            }
            let sum=ntl_snapshot_hash_g2b23(&out);
            out.extend_from_slice(&sum);
            Ok(out)
        }

        fn ntl_restore_g2b23(state:&GuardedSettlement,bytes:&[u8])
            ->Result<NtlInboxG2B22,NtlRestoreErrorG2B23>
        {
            use self::NtlRestoreErrorG2B23::*;
            if bytes.len()<NTL_SNAP_HEADER_G2B23+32 || bytes.len()>NTL_SNAP_MAX_G2B23
                || !bytes.starts_with(NTL_SNAP_MAGIC_G2B23) {return Err(Format);}
            let end=bytes.len()-32;
            if &ntl_snapshot_hash_g2b23(&bytes[..end])[..]!=&bytes[end..] {return Err(Format);}
            let offset=NTL_SNAP_MAGIC_G2B23.len();
            if &bytes[offset..offset+32]!=&monetary_fingerprint_g2b16(state)[..] {return Err(Stale);}
            let count=u32::from_be_bytes(bytes[offset+32..offset+36].try_into().map_err(|_|Format)?) as usize;
            if count>NTL_LIMIT_G2B22 {return Err(Format);}
            let mut cursor=NTL_SNAP_HEADER_G2B23;
            let mut candidate=NtlInboxG2B22::new(state);
            for _ in 0..count {
                let after=cursor.checked_add(4).ok_or(Format)?;
                if after>end {return Err(Format);}
                let len=u32::from_be_bytes(bytes[cursor..after].try_into().map_err(|_|Format)?) as usize;
                if len==0 || len>NTL_FRAME_G2B22 {return Err(Format);}
                cursor=after.checked_add(len).ok_or(Format)?;
                if cursor>end {return Err(Format);}
                if candidate.submit(state,&bytes[after..cursor])!=NtlDecisionG2B22::Accepted {
                    return Err(Invalid);
                }
            }
            if cursor!=end {return Err(Format);}
            // Reject noncanonical ordering, duplicates, trailing bytes.
            if ntl_snapshot_g2b23(&candidate)?.as_slice()!=bytes {return Err(Format);}
            // Only a fully validated candidate is returned; input state untouched.
            Ok(candidate)
        }

        fn ntl_read_snapshot_g2b23(path:&std::path::Path)
            ->Result<Vec<u8>,NtlRestoreErrorG2B23>
        {
            use self::NtlRestoreErrorG2B23::*;
            use std::io::Read;
            let file=std::fs::File::open(path).map_err(|_|Io)?;
            if file.metadata().map_err(|_|Io)?.len()>NTL_SNAP_MAX_G2B23 as u64 {return Err(Format);}
            let mut raw=Vec::new();
            file.take(NTL_SNAP_MAX_G2B23 as u64+1).read_to_end(&mut raw).map_err(|_|Io)?;
            if raw.len()>NTL_SNAP_MAX_G2B23 {return Err(Format);}
            Ok(raw)
        }

        #[test]
        fn r32b5leg2b23_ntl_snapshot_revalidation() {
            use self::NtlDecisionG2B22::*;
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let conflict=ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let mut inbox=NtlInboxG2B22::new(&f.state);
            assert_eq!(inbox.submit(&f.state,&a),Accepted);
            assert_eq!(inbox.submit(&f.state,&b),Accepted);
            let snapshot=ntl_snapshot_g2b23(&inbox).unwrap();
            let mut reverse=NtlInboxG2B22::new(&f.state);
            assert_eq!(reverse.submit(&f.state,&b),Accepted);
            assert_eq!(reverse.submit(&f.state,&a),Accepted);
            assert_eq!(snapshot,ntl_snapshot_g2b23(&reverse).unwrap());
            drop(inbox);
            let mut restored=ntl_restore_g2b23(&f.state,&snapshot).unwrap();
            assert_eq!(restored.entries.len(),2);
            assert_eq!(restored.submit(&f.state,&a),Duplicate);
            assert_eq!(restored.submit(&f.state,&conflict),Conflict);
            assert_eq!(snapshot,ntl_snapshot_g2b23(&restored).unwrap());
            assert_eq!(&f.state,&before);
            println!("G2B23_NTL_SNAPSHOT_CANONICAL_REVALIDATED_OK");
        }

        #[test]
        fn r32b5leg2b23_ntl_invalid_snapshots() {
            use self::NtlRestoreErrorG2B23::*;
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let conflict=ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let construct=|entries:&[&[u8]]| {
                let mut packet=NTL_SNAP_MAGIC_G2B23.to_vec();
                packet.extend_from_slice(&monetary_fingerprint_g2b16(&f.state));
                packet.extend_from_slice(&(entries.len() as u32).to_be_bytes());
                for receipt in entries {
                    packet.extend_from_slice(&(receipt.len() as u32).to_be_bytes());
                    packet.extend_from_slice(receipt);
                }
                let digest=ntl_snapshot_hash_g2b23(&packet);
                packet.extend_from_slice(&digest);
                packet
            };
            let valid=construct(&[&a]);
            assert!(ntl_restore_g2b23(&f.state,&valid).is_ok());
            for n in [0,NTL_SNAP_HEADER_G2B23-1,valid.len()-1] {
                assert_eq!(ntl_restore_g2b23(&f.state,&valid[..n]).err(),Some(Format));
            }
            let mut corrupt=valid.clone();
            corrupt[NTL_SNAP_HEADER_G2B23+4]^=1;
            assert_eq!(ntl_restore_g2b23(&f.state,&corrupt).err(),Some(Format));
            assert_eq!(ntl_restore_g2b23(&f.state,&construct(&[&a,&a])).err(),Some(Invalid));
            assert_eq!(ntl_restore_g2b23(&f.state,&construct(&[&a,&conflict])).err(),Some(Invalid));
            assert_eq!(ntl_restore_g2b23(&f.state,&construct(&[&a,&a,&a])).err(),Some(Format));
            // Forge a transaction signature, recompute BOTH checksums.
            let mut raw=f.txs[0].canonical_bytes().unwrap();
            let i=raw.len()-3309; raw[i]^=1;
            let forged=ntl_envelope_g2b21(monetary_fingerprint_g2b16(&f.state),
                f.txs[0].intent().intent_id().unwrap(),&raw).unwrap();
            assert_eq!(ntl_restore_g2b23(&f.state,&construct(&[&forged])).err(),Some(Invalid));
            assert_eq!(&f.state,&before);
            println!("G2B23_NTL_CORRUPT_DUPLICATE_CONFLICT_FORGED_REJECTED_OK");
        }

        #[test]
        fn r32b5leg2b23_ntl_branch_change() {
            use self::NtlRestoreErrorG2B23::Stale;
            let f=ntl_fixture_g2b20();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let mut inbox=NtlInboxG2B22::new(&f.state);
            assert_eq!(inbox.submit(&f.state,&a),NtlDecisionG2B22::Accepted);
            let old=ntl_snapshot_g2b23(&inbox).unwrap();
            let ba=signed_block_g2b15(&f.state,102,std::slice::from_ref(&f.txs[0]),&f.reward);
            let bb=signed_block_g2b15(&f.state,102,std::slice::from_ref(&f.conflict),&f.reward);
            let left=apply_wire_g2b18(&f.state,&pack_g2b15(&ba).unwrap(),NTL_NOW_G2B20).unwrap();
            let right=apply_wire_g2b18(&f.state,&pack_g2b15(&bb).unwrap(),NTL_NOW_G2B20).unwrap();
            assert_ne!(monetary_fingerprint_g2b16(&left),monetary_fingerprint_g2b16(&right));
            assert_eq!(ntl_restore_g2b23(&left,&old).err(),Some(Stale));
            assert_eq!(ntl_restore_g2b23(&right,&old).err(),Some(Stale));
            assert!(ntl_issue_g2b21(&left,&f.txs[0]).is_err());
            assert!(ntl_issue_g2b21(&right,&f.txs[0]).is_err());
            let receipt=ntl_issue_g2b21(&left,&f.txs[1]).unwrap();
            let mut branch=NtlInboxG2B22::new(&left);
            assert_eq!(branch.submit(&left,&receipt),NtlDecisionG2B22::Accepted);
            let left_snapshot=ntl_snapshot_g2b23(&branch).unwrap();
            assert!(ntl_restore_g2b23(&left,&left_snapshot).is_ok());
            assert_eq!(ntl_restore_g2b23(&right,&left_snapshot).err(),Some(Stale));
            // Branch choice is external; no proof of winning branch here.
            println!("G2B23_NTL_BRANCH_CHANGE_FAIL_CLOSED_OK");
        }

        #[test]
        fn r32b5leg2b23_ntl_snapshot_worker() {
            use std::io::Write;
            let root=match std::env::var_os("NOVBIT_G2B23_ROOT") {
                Some(p)=>std::path::PathBuf::from(p),None=>return,
            };
            let mode=std::env::var("NOVBIT_G2B23_MODE").unwrap();
            let raw=ntl_read_snapshot_g2b23(&root.join("input.test")).unwrap();
            let partial=root.join("inbox.pending");
            let final_path=root.join("inbox.snapshot");
            let mut file=std::fs::OpenOptions::new().create_new(true).write(true).open(&partial).unwrap();
            if mode=="partial" {
                file.write_all(&raw[..raw.len()/2]).unwrap();
                file.sync_all().unwrap();
            } else {
                assert_eq!(mode,"published");
                file.write_all(&raw).unwrap();
                file.sync_all().unwrap();
                drop(file);
                // No overwrite of an existing publication.
                std::fs::hard_link(&partial,&final_path).unwrap();
                // Intentionally leave staging file as if killed immediately.
            }
            write_new_r32leg2a(&root.join("ready.test"),b"READY");
            loop {std::thread::sleep(std::time::Duration::from_secs(1));}
        }

        #[test]
        fn r32b5leg2b23_ntl_process_interruption() {
            use std::process::{Child,Command};
            use std::time::{Duration,Instant};
            struct Worker(Child);
            impl Drop for Worker {
                fn drop(&mut self) {let _=self.0.kill();let _=self.0.wait();}
            }
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let mut inbox=NtlInboxG2B22::new(&f.state);
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            assert_eq!(inbox.submit(&f.state,&a),NtlDecisionG2B22::Accepted);
            let snapshot=ntl_snapshot_g2b23(&inbox).unwrap();
            drop(inbox);
            for mode in ["partial","published"] {
                let dir=TempStoreR32LD::new();
                let root=&dir.0;
                write_new_r32leg2a(&root.join("input.test"),&snapshot);
                let mut worker=Worker(Command::new(std::env::current_exe().unwrap())
                    .arg("r32b5leg2b23_ntl_snapshot_worker").arg("--nocapture")
                    .arg("--test-threads=1").env("NOVBIT_G2B23_ROOT",root)
                    .env("NOVBIT_G2B23_MODE",mode).spawn().unwrap());
                let deadline=Instant::now()+Duration::from_secs(30);
                while std::fs::read(root.join("ready.test")).ok().as_deref()!=Some(b"READY".as_slice()) {
                    assert!(Instant::now()<deadline,"writer startup timeout");
                    assert!(worker.0.try_wait().unwrap().is_none(),"writer exited");
                    std::thread::sleep(Duration::from_millis(50));
                }
                assert!(worker.0.try_wait().unwrap().is_none());
                worker.0.kill().unwrap();
                assert!(!worker.0.wait().unwrap().success());
                let final_path=root.join("inbox.snapshot");
                let pending=root.join("inbox.pending");
                assert!(pending.is_file());
                if mode=="partial" {
                    assert!(!final_path.exists());
                    assert!(ntl_read_snapshot_g2b23(&final_path).is_err());
                    let raw=ntl_read_snapshot_g2b23(&pending).unwrap();
                    assert!(ntl_restore_g2b23(&f.state,&raw).is_err());
                } else {
                    let raw=ntl_read_snapshot_g2b23(&final_path).unwrap();
                    assert_eq!(raw,snapshot);
                    let mut restored=ntl_restore_g2b23(&f.state,&raw).unwrap();
                    assert_eq!(restored.submit(&f.state,&a),NtlDecisionG2B22::Duplicate);
                    assert_eq!(restored.entries.len(),1);
                }
                drop(worker);
                assert_eq!(&f.state,&before);
            }
            println!("G2B23_NTL_KILLED_WRITER_PARTIAL_REJECTED_PUBLISHED_RECOVERED_OK");
        }

        // NTL-05 / G2B24: test-only atomic union of independently revalidated
        // inboxes on exactly the same state anchor. No consensus, settlement,
        // peer authentication, public relay, or winner selection.
        #[derive(Debug,PartialEq,Eq)]
        enum NtlSyncErrorG2B24 { Invalid, Stale, Conflict, Full }

        fn ntl_sync_restore_g2b24(state:&GuardedSettlement, bytes:&[u8])
            ->Result<NtlInboxG2B22,NtlSyncErrorG2B24>
        {
            ntl_restore_g2b23(state,bytes).map_err(|e|match e {
                NtlRestoreErrorG2B23::Stale=>NtlSyncErrorG2B24::Stale,
                _=>NtlSyncErrorG2B24::Invalid,
            })
        }

        // All-or-nothing publication. Revalidate both sides before proposing
        // the union. Identical receipts are idempotent; different witnesses
        // for the same intent are conservatively rejected, not ranked.
        fn ntl_merge_g2b24(state:&GuardedSettlement, local:&mut NtlInboxG2B22,
            incoming:&[u8])->Result<usize,NtlSyncErrorG2B24>
        {
            use self::NtlSyncErrorG2B24 as E;
            use self::NtlDecisionG2B22 as D;
            let old=ntl_snapshot_g2b23(local).map_err(|_|E::Invalid)?;
            let mut candidate=ntl_sync_restore_g2b24(state,&old)?;
            let remote=ntl_sync_restore_g2b24(state,incoming)?;
            let mut added=0;
            for (id,(_,receipt)) in &remote.entries {
                match candidate.submit(state,receipt) {
                    D::Accepted=>added+=1,
                    D::Duplicate=>{
                        if candidate.entries.get(id).map(|(_,saved)|saved.as_slice())
                            !=Some(receipt.as_slice()) {return Err(E::Conflict);}
                    }
                    D::Conflict=>return Err(E::Conflict),
                    D::Full=>return Err(E::Full),
                    D::Stale=>return Err(E::Stale),
                    D::Invalid=>return Err(E::Invalid),
                }
            }
            *local=candidate;
            Ok(added)
        }

        fn ntl_one_g2b24(state:&GuardedSettlement,receipt:&[u8])->NtlInboxG2B22 {
            let mut inbox=NtlInboxG2B22::new(state);
            assert_eq!(inbox.submit(state,receipt),NtlDecisionG2B22::Accepted);
            inbox
        }

        // Only loopback. Sender runs independently so TCP backpressure cannot
        // deadlock a large frame. Existing bounded read uses one global deadline.
        fn ntl_transfer_g2b24(bytes:&[u8])->Vec<u8> {
            use std::io::Write;
            let (mut send,mut receive)=pair_g2b19();
            assert!(!bytes.is_empty() && bytes.len()<=NTL_SNAP_MAX_G2B23);
            let payload=bytes.to_vec();
            let sender=std::thread::spawn(move || {
                let len=u32::try_from(payload.len()).unwrap();
                send.write_all(&len.to_be_bytes()).unwrap();
                for chunk in payload.chunks(997) {send.write_all(chunk).unwrap();}
            });
            let packet=ntl_read_g2b22(&mut receive,NTL_SNAP_MAX_G2B23).unwrap();
            sender.join().unwrap();
            packet
        }

        #[test]
        fn r32b5leg2b24_ntl_three_inboxes() {
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let mut x=ntl_one_g2b24(&f.state,&a);
            let mut y=ntl_one_g2b24(&f.state,&b);
            let mut z=NtlInboxG2B22::new(&f.state);
            let sx=ntl_snapshot_g2b23(&x).unwrap();
            let sy=ntl_snapshot_g2b23(&y).unwrap();
            assert_eq!(ntl_merge_g2b24(&f.state,&mut x,&ntl_transfer_g2b24(&sy)),Ok(1));
            assert_eq!(ntl_merge_g2b24(&f.state,&mut y,&ntl_transfer_g2b24(&sx)),Ok(1));
            let complete=ntl_snapshot_g2b23(&x).unwrap();
            assert_eq!(complete,ntl_snapshot_g2b23(&y).unwrap());
            assert_eq!(ntl_merge_g2b24(&f.state,&mut z,&ntl_transfer_g2b24(&complete)),Ok(2));
            assert_eq!(ntl_merge_g2b24(&f.state,&mut z,&complete),Ok(0));
            assert_eq!(ntl_merge_g2b24(&f.state,&mut z,&sx),Ok(0));
            assert_eq!(complete,ntl_snapshot_g2b23(&z).unwrap());
            assert_eq!(&f.state,&before);
            println!("G2B24_NTL_THREE_INBOXES_CANONICAL_UNION_REPLAY_OK");
        }

        #[test]
        fn r32b5leg2b24_ntl_conflict_atomic() {
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let conflict=ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let mut x=ntl_one_g2b24(&f.state,&a);
            let mut y=ntl_one_g2b24(&f.state,&conflict);
            assert_eq!(y.submit(&f.state,&b),NtlDecisionG2B22::Accepted);
            let sx=ntl_snapshot_g2b23(&x).unwrap();
            let sy=ntl_snapshot_g2b23(&y).unwrap();
            assert_eq!(ntl_merge_g2b24(&f.state,&mut x,&sy),Err(NtlSyncErrorG2B24::Conflict));
            assert_eq!(ntl_snapshot_g2b23(&x).unwrap(),sx);
            assert_eq!(ntl_merge_g2b24(&f.state,&mut y,&sx),Err(NtlSyncErrorG2B24::Conflict));
            assert_eq!(ntl_snapshot_g2b23(&y).unwrap(),sy);
            assert_eq!(&f.state,&before);
            println!("G2B24_NTL_CONFLICT_ATOMIC_NO_WINNER_OK");
        }

        #[test]
        fn r32b5leg2b24_ntl_stale_branch() {
            let f=ntl_fixture_g2b20();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let old=ntl_snapshot_g2b23(&ntl_one_g2b24(&f.state,&a)).unwrap();
            let ba=signed_block_g2b15(&f.state,102,std::slice::from_ref(&f.txs[0]),&f.reward);
            let bb=signed_block_g2b15(&f.state,102,std::slice::from_ref(&f.conflict),&f.reward);
            let left=apply_wire_g2b18(&f.state,&pack_g2b15(&ba).unwrap(),NTL_NOW_G2B20).unwrap();
            let right=apply_wire_g2b18(&f.state,&pack_g2b15(&bb).unwrap(),NTL_NOW_G2B20).unwrap();
            let before_left=left.clone();
            let before_right=right.clone();
            assert_ne!(monetary_fingerprint_g2b16(&left),monetary_fingerprint_g2b16(&right));
            let receipt=ntl_issue_g2b21(&left,&f.txs[1]).unwrap();
            let mut x=ntl_one_g2b24(&left,&receipt);
            let xl=ntl_snapshot_g2b23(&x).unwrap();
            let mut y=NtlInboxG2B22::new(&right);
            let yr=ntl_snapshot_g2b23(&y).unwrap();
            assert_eq!(ntl_merge_g2b24(&right,&mut y,&xl),Err(NtlSyncErrorG2B24::Stale));
            assert_eq!(ntl_merge_g2b24(&left,&mut x,&yr),Err(NtlSyncErrorG2B24::Stale));
            assert_eq!(ntl_merge_g2b24(&left,&mut x,&old),Err(NtlSyncErrorG2B24::Stale));
            assert_eq!(ntl_merge_g2b24(&right,&mut x,&yr),Err(NtlSyncErrorG2B24::Stale));
            assert_eq!(ntl_snapshot_g2b23(&x).unwrap(),xl);
            assert_eq!(ntl_snapshot_g2b23(&y).unwrap(),yr);
            assert_eq!(&left,&before_left);
            assert_eq!(&right,&before_right);
            println!("G2B24_NTL_DIVERGENT_AND_STALE_ANCHORS_REJECTED_OK");
        }

        #[test]
        fn r32b5leg2b24_ntl_invalid_snapshots() {
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let mut x=ntl_one_g2b24(&f.state,&a);
            let sx=ntl_snapshot_g2b23(&x).unwrap();
            let sy=ntl_snapshot_g2b23(&ntl_one_g2b24(&f.state,&b)).unwrap();
            let mut corrupt=sy.clone();
            corrupt[NTL_SNAP_HEADER_G2B23+4]^=1;
            for invalid in [&[][..],&sy[..sy.len()-1],&corrupt[..]] {
                assert_eq!(ntl_merge_g2b24(&f.state,&mut x,invalid),Err(NtlSyncErrorG2B24::Invalid));
                assert_eq!(ntl_snapshot_g2b23(&x).unwrap(),sx);
            }
            // Recompute receipt and snapshot checksums after signature tampering.
            let mut raw=f.txs[1].canonical_bytes().unwrap();
            let i=raw.len()-3309; raw[i]^=1;
            let forged=ntl_envelope_g2b21(monetary_fingerprint_g2b16(&f.state),
                f.txs[1].intent().intent_id().unwrap(),&raw).unwrap();
            let mut packet=NTL_SNAP_MAGIC_G2B23.to_vec();
            packet.extend_from_slice(&monetary_fingerprint_g2b16(&f.state));
            packet.extend_from_slice(&1u32.to_be_bytes());
            packet.extend_from_slice(&(forged.len() as u32).to_be_bytes());
            packet.extend_from_slice(&forged);
            let hash=ntl_snapshot_hash_g2b23(&packet);
            packet.extend_from_slice(&hash);
            assert_eq!(ntl_merge_g2b24(&f.state,&mut x,&packet),Err(NtlSyncErrorG2B24::Invalid));
            assert_eq!(ntl_snapshot_g2b23(&x).unwrap(),sx);
            assert_eq!(&f.state,&before);
            println!("G2B24_NTL_CORRUPT_FORGED_SNAPSHOTS_REJECTED_OK");
        }

        #[test]
        fn r32b5leg2b24_ntl_disconnect_and_replay() {
            use std::io::{Write,ErrorKind};
            use std::net::Shutdown;
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let mut x=ntl_one_g2b24(&f.state,&a);
            let sy=ntl_snapshot_g2b23(&ntl_one_g2b24(&f.state,&b)).unwrap();
            let sx=ntl_snapshot_g2b23(&x).unwrap();
            // The receiver cannot merge until a whole bounded frame arrives.
            for wire in [vec![0,0],vec![0,0,0,8,1,2]] {
                let (mut send,mut recv)=pair_g2b19();
                send.write_all(&wire).unwrap();
                send.shutdown(Shutdown::Write).unwrap();
                assert_eq!(ntl_read_g2b22(&mut recv,NTL_SNAP_MAX_G2B23).unwrap_err().kind(),
                    ErrorKind::UnexpectedEof);
                assert_eq!(ntl_snapshot_g2b23(&x).unwrap(),sx);
            }
            let (mut send,mut recv)=pair_g2b19();
            let too_big=u32::try_from(NTL_SNAP_MAX_G2B23+1).unwrap();
            send.write_all(&too_big.to_be_bytes()).unwrap();
            assert_eq!(ntl_read_g2b22(&mut recv,NTL_SNAP_MAX_G2B23).unwrap_err().kind(),
                ErrorKind::InvalidData);
            drop(recv); drop(send);
            assert_eq!(ntl_snapshot_g2b23(&x).unwrap(),sx);
            assert_eq!(ntl_merge_g2b24(&f.state,&mut x,&ntl_transfer_g2b24(&sy)),Ok(1));
            let merged=ntl_snapshot_g2b23(&x).unwrap();
            assert_eq!(ntl_merge_g2b24(&f.state,&mut x,&ntl_transfer_g2b24(&sy)),Ok(0));
            assert_eq!(ntl_snapshot_g2b23(&x).unwrap(),merged);
            assert_eq!(&f.state,&before);
            println!("G2B24_NTL_TRUNCATED_OVERSIZE_RECONNECT_REPLAY_OK");
        }

        #[test]
        fn r32b5leg2b24_ntl_capacity_atomic() {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext,authorize_spend};
            const REWARD:u64=50*100_000_000;
            let (public,secret)=generate_keys().unwrap();
            let owner=HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public,_)=generate_keys().unwrap();
            let recipient=HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner,recipient);
            let reward=payment_r32k(owner,REWARD);
            let mut state=anchor_g2b16();
            let mut inputs=Vec::new();
            for height in 1..=102 {
                let block=signed_block_g2b15(&state,height,&[],&reward);
                if height<=3 {inputs.push(block.reward.as_ref().unwrap().0);}
                state=apply_wire_g2b18(&state,&pack_g2b15(&block).unwrap(),NTL_NOW_G2B20).unwrap();
            }
            let before=state.clone();
            let make=|input:Id| {
                let intent=HybridIntent::new(NET_G2B15,CHECK_G2B15,vec![input],
                    vec![payment_r32k(recipient,REWARD)],0).unwrap();
                let context=SpendContext {network:NET_G2B15,checkpoint:CHECK_G2B15,
                    transaction:intent.intent_id().unwrap(),input,owner:owner.identity()};
                let auth=authorize_spend(&context,&public,&secret).unwrap();
                let tx=HybridSignedTransaction::new(intent,vec![auth]).unwrap();
                ntl_issue_g2b21(&state,&tx).unwrap()
            };
            let a=make(inputs[0]); let b=make(inputs[1]); let c=make(inputs[2]);
            let mut x=ntl_one_g2b24(&state,&a);
            let mut y=ntl_one_g2b24(&state,&b);
            assert_eq!(y.submit(&state,&c),NtlDecisionG2B22::Accepted);
            let sx=ntl_snapshot_g2b23(&x).unwrap();
            let sy=ntl_snapshot_g2b23(&y).unwrap();
            // One free slot, two valid distinct incoming receipts: the first
            // candidate insertion must be rolled back when the second fails.
            assert_eq!(ntl_merge_g2b24(&state,&mut x,&sy),Err(NtlSyncErrorG2B24::Full));
            assert_eq!(ntl_snapshot_g2b23(&x).unwrap(),sx);
            assert_eq!(ntl_merge_g2b24(&state,&mut x,
                &ntl_snapshot_g2b23(&ntl_one_g2b24(&state,&b)).unwrap()),Ok(1));
            let full=ntl_snapshot_g2b23(&x).unwrap();
            assert_eq!(ntl_merge_g2b24(&state,&mut x,&sy),Err(NtlSyncErrorG2B24::Full));
            assert_eq!(ntl_snapshot_g2b23(&x).unwrap(),full);
            assert_eq!(&state,&before);
            println!("G2B24_NTL_CAPACITY_ATOMIC_ROLLBACK_OK");
        }

        // NTL-06 / G2B25: three separate processes with bounded loopback
        // peer-to-peer snapshot relay. The test harness schedules exchanges;
        // it does not relay peer payloads on PUSH. No public protocol,
        // peer authentication, autonomous discovery, consensus or finality.
        const NTL_PACKET_G2B25:usize=NTL_SNAP_MAX_G2B23+37;

        fn ntl_write_g2b25(s:&mut std::net::TcpStream,p:&[u8])->std::io::Result<()> {
            use std::io::{Write,Error,ErrorKind};
            if p.is_empty() || p.len()>NTL_PACKET_G2B25 {
                return Err(Error::new(ErrorKind::InvalidData,"NTL peer frame"));
            }
            let n=u32::try_from(p.len()).map_err(|_|Error::new(ErrorKind::InvalidData,"length"))?;
            s.write_all(&n.to_be_bytes())?;
            s.write_all(p)
        }

        fn ntl_connect_g2b25(port:u16)->std::io::Result<std::net::TcpStream> {
            use std::time::Duration;
            let address=std::net::SocketAddr::from(([127,0,0,1],port));
            let s=std::net::TcpStream::connect_timeout(&address,Duration::from_secs(3))?;
            s.set_nodelay(true)?;
            s.set_write_timeout(Some(Duration::from_secs(5)))?;
            Ok(s)
        }

        fn ntl_call_g2b25(port:u16,request:&[u8])->std::io::Result<Vec<u8>> {
            let mut s=ntl_connect_g2b25(port)?;
            ntl_write_g2b25(&mut s,request)?;
            ntl_read_g2b22(&mut s,NTL_PACKET_G2B25)
        }

        fn ntl_merge_code_g2b25(state:&GuardedSettlement,inbox:&mut NtlInboxG2B22,p:&[u8])->u8 {
            match ntl_merge_g2b24(state,inbox,p) {
                Ok(n)=>n as u8, // bounded by NTL_LIMIT_G2B22 (= 2)
                Err(NtlSyncErrorG2B24::Invalid)=>10,
                Err(NtlSyncErrorG2B24::Stale)=>11,
                Err(NtlSyncErrorG2B24::Conflict)=>12,
                Err(NtlSyncErrorG2B24::Full)=>13,
            }
        }

        // Test controller and peers share this command framing, bound only to
        // 127.0.0.1. No claim that these commands are safe for public endpoints.
        #[test]
        fn r32b5leg2b25_ntl_peer_worker() {
            use std::io::ErrorKind;
            use std::time::{Duration,Instant};
            let root=match std::env::var_os("NOVBIT_G2B25_ROOT") {
                Some(path)=>std::path::PathBuf::from(path),None=>return,
            };
            let blocks=std::path::PathBuf::from(std::env::var_os("NOVBIT_G2B25_BLOCKS").unwrap());
            let mut state=anchor_g2b16();
            // The child receives only signed blocks, no wallet secret key and
            // no serialized monetary state. Independently validate the prefix.
            for height in 1..=101 {
                let path=blocks.join(format!("block-{}.test",height));
                assert!(std::fs::metadata(&path).unwrap().len()<=FRAME_MAX_G2B18 as u64);
                let raw=std::fs::read(path).unwrap();
                assert!(raw.len()<=FRAME_MAX_G2B18);
                state=apply_wire_g2b18(&state,&raw,NTL_NOW_G2B20).unwrap();
            }
            let before=state.clone();
            let anchor=monetary_fingerprint_g2b16(&state);
            let mut inbox=NtlInboxG2B22::new(&state);
            let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let own=listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            write_new_r32leg2a(&root.join("port.test"),own.to_string().as_bytes());
            write_new_r32leg2a(&root.join("ready.test"),b"READY");
            let deadline=Instant::now()+Duration::from_secs(180);
            let mut served=0usize;
            loop {
                assert!(Instant::now()<deadline,"peer lifetime exceeded");
                let (mut s,peer)=match listener.accept() {
                    Ok(pair)=>pair,
                    Err(e) if e.kind()==ErrorKind::WouldBlock=>{
                        std::thread::sleep(Duration::from_millis(10));continue;
                    }
                    Err(e)=>panic!("accept: {}",e),
                };
                assert!(peer.ip().is_loopback());
                assert!(served<64,"peer request bound exceeded");
                served+=1;
                s.set_nonblocking(false).unwrap();
                s.set_nodelay(true).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let request=match ntl_read_g2b22(&mut s,NTL_PACKET_G2B25) {
                    Ok(raw)=>raw,
                    Err(_)=>{assert_eq!(&state,&before);continue;},
                };
                let mut stop=false;
                let reply=match request[0] {
                    b'G' if request.len()==1=>{
                        let mut result=std::process::id().to_be_bytes().to_vec();
                        result.extend_from_slice(&anchor);
                        result.extend_from_slice(&ntl_snapshot_g2b23(&inbox).unwrap());
                        result
                    }
                    b'M'=>vec![ntl_merge_code_g2b25(&state,&mut inbox,&request[1..])],
                    b'P' if request.len()==3=>{
                        let port=u16::from_be_bytes([request[1],request[2]]);
                        if port==0 || port==own {vec![10]} else {
                            let mut message=vec![b'M'];
                            message.extend_from_slice(&ntl_snapshot_g2b23(&inbox).unwrap());
                            // A direct peer connection, not a harness relay.
                            match ntl_call_g2b25(port,&message) {
                                Ok(reply) if reply.len()==1 && matches!(reply[0],0..=2|10..=13)=>reply,
                                _=>vec![14], // unavailable peer or invalid acknowledgement
                            }
                        }
                    }
                    b'S' if request.len()==1=>{stop=true;vec![0]},
                    _=>vec![10],
                };
                assert_eq!(&state,&before);
                // Lost acknowledgements must not crash the receiving peer.
                // The sender can retry; identical receipts remain idempotent.
                let _=ntl_write_g2b25(&mut s,&reply);
                if stop {break;}
            }
            println!("G2B25_NTL_PEER_WORKER_STATE_UNCHANGED_OK|PID={}",std::process::id());
        }

        struct NtlPeerG2B25 {
            child:std::process::Child,
            port:u16,
        }

        impl Drop for NtlPeerG2B25 {
            fn drop(&mut self) {let _=self.child.kill();let _=self.child.wait();}
        }

        impl NtlPeerG2B25 {
            fn start(root:&std::path::Path,blocks:&std::path::Path)->Self {
                use std::time::{Duration,Instant};
                std::fs::create_dir(root).unwrap();
                let child=std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("r32b5leg2b25_ntl_peer_worker")
                    .arg("--nocapture").arg("--test-threads=1")
                    .env("NOVBIT_G2B25_ROOT",root)
                    .env("NOVBIT_G2B25_BLOCKS",blocks).spawn().unwrap();
                let mut peer=Self{child,port:0};
                let deadline=Instant::now()+Duration::from_secs(45);
                while std::fs::read(root.join("ready.test")).ok().as_deref()!=Some(b"READY".as_slice()) {
                    assert!(Instant::now()<deadline,"peer start timeout");
                    assert!(peer.child.try_wait().unwrap().is_none(),"peer exited");
                    std::thread::sleep(Duration::from_millis(20));
                }
                peer.port=std::fs::read_to_string(root.join("port.test")).unwrap().parse().unwrap();
                assert_ne!(peer.port,0);
                peer
            }

            fn call(&self,request:&[u8])->Vec<u8> {ntl_call_g2b25(self.port,request).unwrap()}

            fn snapshot(&self,state:&GuardedSettlement)->Vec<u8> {
                let raw=self.call(b"G");
                assert!(raw.len()>36);
                assert_eq!(u32::from_be_bytes(raw[..4].try_into().unwrap()),self.child.id());
                assert_ne!(self.child.id(),std::process::id());
                assert_eq!(&raw[4..36],&monetary_fingerprint_g2b16(state)[..]);
                let data=raw[36..].to_vec();
                assert!(ntl_restore_g2b23(state,&data).is_ok());
                data
            }

            fn seed(&self,snapshot:&[u8])->u8 {
                let mut packet=vec![b'M'];
                packet.extend_from_slice(snapshot);
                let reply=self.call(&packet);
                assert_eq!(reply.len(),1);
                reply[0]
            }

            fn push(&self,other:&Self)->u8 {self.push_port(other.port)}
            fn push_port(&self,port:u16)->u8 {
                let mut packet=vec![b'P'];
                packet.extend_from_slice(&port.to_be_bytes());
                let reply=self.call(&packet);
                assert_eq!(reply.len(),1);
                reply[0]
            }

            fn stop(&mut self) {
                use std::time::{Duration,Instant};
                assert_eq!(self.call(b"S"),vec![0]);
                let deadline=Instant::now()+Duration::from_secs(15);
                loop {
                    if let Some(status)=self.child.try_wait().unwrap() {
                        assert!(status.success());break;
                    }
                    assert!(Instant::now()<deadline,"peer stop timeout");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }

            fn crash(&mut self) {
                assert!(self.child.try_wait().unwrap().is_none());
                self.child.kill().unwrap();
                assert!(!self.child.wait().unwrap().success());
            }
        }

        // Parent creates the signed fixture; children validate the exact
        // same prefix, while keeping only their own in-memory inbox.
        fn ntl_peer_fixture_g2b25(blocks:&std::path::Path)
            ->(GuardedSettlement,Vec<u8>,Vec<u8>,Vec<u8>)
        {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext,authorize_spend};
            std::fs::create_dir(blocks).unwrap();
            const REWARD:u64=50*100_000_000;
            let (public,secret)=generate_keys().unwrap();
            let owner=HybridOwner::from_public_key(&public).unwrap();
            let (recipient_public,_)=generate_keys().unwrap();
            let recipient=HybridOwner::from_public_key(&recipient_public).unwrap();
            assert_ne!(owner,recipient);
            let reward=payment_r32k(owner,REWARD);
            let mut state=anchor_g2b16();
            let mut inputs=Vec::new();
            for height in 1..=101 {
                let block=signed_block_g2b15(&state,height,&[],&reward);
                if height<=2 {inputs.push(block.reward.as_ref().unwrap().0);}
                let wire=pack_g2b15(&block).unwrap();
                state=apply_wire_g2b18(&state,&wire,NTL_NOW_G2B20).unwrap();
                write_new_r32leg2a(&blocks.join(format!("block-{}.test",height)),&wire);
            }
            let make=|input:Id,to:HybridOwner| {
                let intent=HybridIntent::new(NET_G2B15,CHECK_G2B15,vec![input],
                    vec![payment_r32k(to,REWARD)],0).unwrap();
                let context=SpendContext {network:NET_G2B15,checkpoint:CHECK_G2B15,
                    transaction:intent.intent_id().unwrap(),input,owner:owner.identity()};
                let auth=authorize_spend(&context,&public,&secret).unwrap();
                let tx=HybridSignedTransaction::new(intent,vec![auth]).unwrap();
                let r=ntl_issue_g2b21(&state,&tx).unwrap();
                ntl_snapshot_g2b23(&ntl_one_g2b24(&state,&r)).unwrap()
            };
            let a=make(inputs[0],recipient);
            let b=make(inputs[1],recipient);
            let c=make(inputs[0],owner);
            (state,a,b,c)
        }

        #[test]
        fn r32b5leg2b25_ntl_three_process_relay_restart() {
            let dir=TempStoreR32LD::new();
            let root=&dir.0;
            let blocks=root.join("blocks");
            let (state,a,b,_)=ntl_peer_fixture_g2b25(&blocks);
            let old=state.clone();
            let empty=ntl_snapshot_g2b23(&NtlInboxG2B22::new(&state)).unwrap();
            let mut x=NtlPeerG2B25::start(&root.join("x"),&blocks);
            let mut y=NtlPeerG2B25::start(&root.join("y"),&blocks);
            let mut z=NtlPeerG2B25::start(&root.join("z"),&blocks);
            let pids=[x.child.id(),y.child.id(),z.child.id()];
            assert_ne!(pids[0],pids[1]); assert_ne!(pids[0],pids[2]); assert_ne!(pids[1],pids[2]);
            assert_eq!(x.snapshot(&state),empty);
            assert_eq!(y.snapshot(&state),empty);
            assert_eq!(z.snapshot(&state),empty);
            assert_eq!(x.seed(&a),1);
            // Real payload travels x -> y -> z, never through the controller.
            assert_eq!(x.push(&y),1);
            assert_eq!(y.push(&z),1);
            assert_eq!(z.snapshot(&state),a);
            assert_eq!(x.push(&z),0);
            let dead_port=y.port;
            y.crash();
            assert_eq!(x.push_port(dead_port),14);
            assert_eq!(x.snapshot(&state),a);
            assert_eq!(z.seed(&b),1);
            assert_eq!(z.push(&x),1);
            let complete=z.snapshot(&state);
            assert_eq!(x.snapshot(&state),complete);
            assert_eq!(ntl_restore_g2b23(&state,&complete).unwrap().entries.len(),2);
            // Fresh process: independently reconstruct prefix and resync.
            let mut y2=NtlPeerG2B25::start(&root.join("y-restart"),&blocks);
            assert_ne!(y2.child.id(),x.child.id());
            assert_ne!(y2.child.id(),z.child.id());
            assert_eq!(y2.snapshot(&state),empty);
            assert_eq!(x.push(&y2),2);
            assert_eq!(y2.snapshot(&state),complete);
            assert_eq!(z.push(&y2),0);
            assert_eq!(&state,&old);
            x.stop(); z.stop(); y2.stop();
            println!("G2B25_NTL_THREE_PROCESSES_RELAY_LOSS_RESTART_OK");
        }

        #[test]
        fn r32b5leg2b25_ntl_peer_conflict_and_bad_frame() {
            use std::io::Write;
            use std::net::Shutdown;
            let dir=TempStoreR32LD::new();
            let root=&dir.0;
            let blocks=root.join("blocks");
            let (state,a,b,conflict)=ntl_peer_fixture_g2b25(&blocks);
            let old=state.clone();
            let mut x=NtlPeerG2B25::start(&root.join("x"),&blocks);
            let mut y=NtlPeerG2B25::start(&root.join("y"),&blocks);
            assert_eq!(x.seed(&a),1);
            assert_eq!(y.seed(&conflict),1);
            assert_eq!(y.seed(&b),1);
            let sx=x.snapshot(&state);
            let sy=y.snapshot(&state);
            assert_eq!(y.push(&x),12);
            assert_eq!(x.push(&y),12);
            assert_eq!(x.snapshot(&state),sx);
            assert_eq!(y.snapshot(&state),sy);
            let mut corrupted=sy.clone(); corrupted[NTL_SNAP_HEADER_G2B23+4]^=1;
            assert_eq!(x.seed(&corrupted),10);
            // Partial and oversized frame, then a fresh valid command.
            for wire in [vec![0,0,0,8,b'M',1],u32::MAX.to_be_bytes().to_vec()] {
                let mut s=ntl_connect_g2b25(x.port).unwrap();
                s.write_all(&wire).unwrap();
                let _=s.shutdown(Shutdown::Write);
                // Wait for this connection to be discarded before proceeding.
                assert!(ntl_read_g2b22(&mut s,NTL_PACKET_G2B25).is_err());
            }
            assert_eq!(x.snapshot(&state),sx);
            assert_eq!(x.seed(&b),1);
            assert_eq!(x.seed(&a),0);
            assert_eq!(&state,&old);
            assert_eq!(y.snapshot(&state),sy);
            x.stop(); y.stop();
            println!("G2B25_NTL_CONFLICT_BAD_FRAME_ATOMIC_RECOVERY_OK");
        }

        // NTL-07: test-only automatic pull synchronization over loopback.
        // Fixed peer names and temporary port files are a laboratory discovery
        // mechanism. No public networking, admission authority or finality.
        const NTL_AUTO_PACKET_G2B26:usize=NTL_SNAP_MAX_G2B23+128;
        const NTL_AUTO_STATS_G2B26:usize=6;

        fn ntl_auto_write_g2b26(s:&mut std::net::TcpStream,p:&[u8])->std::io::Result<()> {
            use std::io::{Write,Error,ErrorKind};
            if p.is_empty() || p.len()>NTL_AUTO_PACKET_G2B26 {
                return Err(Error::new(ErrorKind::InvalidData,"auto frame size"));
            }
            let n=u32::try_from(p.len()).map_err(|_|Error::new(ErrorKind::InvalidData,"length"))?;
            s.write_all(&n.to_be_bytes())?;
            s.write_all(p)
        }

        fn ntl_auto_call_g2b26(port:u16,p:&[u8])->std::io::Result<Vec<u8>> {
            let mut s=ntl_connect_g2b25(port)?;
            ntl_auto_write_g2b26(&mut s,p)?;
            ntl_read_g2b22(&mut s,NTL_AUTO_PACKET_G2B26)
        }

        // Pollers do not access the monetary state. They deliver bounded
        // candidate snapshots to the owning event loop for revalidation.
        // Digest equality is only a bandwidth optimization, not authentication.
        fn ntl_auto_poll_g2b26(
            base:std::path::PathBuf, peers:Vec<String>,
            running:std::sync::Arc<std::sync::atomic::AtomicBool>,
            counters:std::sync::Arc<[std::sync::atomic::AtomicUsize;4]>,
            tx:std::sync::mpsc::SyncSender<Vec<u8>>,
        ) {
            use std::sync::atomic::Ordering::Relaxed;
            use std::time::Duration;
            let mut cache=vec![None::<Id>;peers.len()];
            while running.load(Relaxed) {
                if !base.join("go.test").is_file() {
                    std::thread::sleep(Duration::from_millis(50));continue;
                }
                for (i,name) in peers.iter().enumerate() {
                    if !running.load(Relaxed) {return;}
                    counters[0].fetch_add(1,Relaxed);
                    let port=std::fs::read_to_string(base.join(name).join("port.test"))
                        .ok().and_then(|v|v.parse::<u16>().ok()).filter(|p|*p!=0);
                    let mut request=vec![b'H'];
                    if let Some(hash)=cache[i] {request.extend_from_slice(&hash);}
                    let reply=port.and_then(|p|ntl_auto_call_g2b26(p,&request).ok());
                    match reply {
                        Some(ref r) if r.as_slice()==b"N" && cache[i].is_some()=>{
                            counters[2].fetch_add(1,Relaxed);
                        }
                        Some(r) if r.len()>1 && r[0]==b'D' && r.len()-1<=NTL_SNAP_MAX_G2B23=>{
                            let raw=r[1..].to_vec();
                            let hash=ntl_snapshot_hash_g2b23(&raw);
                            if cache[i]==Some(hash) {
                                counters[2].fetch_add(1,Relaxed);
                                continue;
                            }
                            // Bounded queue; cache only after successful enqueue.
                            match tx.try_send(raw) {
                                Ok(())=>{cache[i]=Some(hash);counters[3].fetch_add(1,Relaxed);}
                                Err(std::sync::mpsc::TrySendError::Full(_))=>{},
                                Err(std::sync::mpsc::TrySendError::Disconnected(_))=>return,
                            }
                        }
                        _=>{counters[1].fetch_add(1,Relaxed);}
                    }
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }

        #[test]
        fn r32b5leg2b26_ntl_auto_worker() {
            use std::io::ErrorKind;
            use std::sync::{Arc,mpsc,atomic::{AtomicBool,AtomicUsize,Ordering::Relaxed}};
            use std::time::{Duration,Instant};
            let root=match std::env::var_os("NOVBIT_G2B26_ROOT") {
                Some(p)=>std::path::PathBuf::from(p),None=>return,
            };
            let base=root.parent().unwrap().to_path_buf();
            let own=root.file_name().unwrap().to_str().unwrap();
            let peers:Vec<String>=std::env::var("NOVBIT_G2B26_PEERS").unwrap()
                .split(',').map(|p|p.to_owned()).collect();
            assert!(!peers.is_empty() && peers.len()<=2);
            assert!(peers.iter().all(|p|matches!(p.as_str(),"x"|"y"|"z") && p.as_str()!=own));
            let mut state=anchor_g2b16();
            for height in 1..=101 {
                let path=base.join("blocks").join(format!("block-{}.test",height));
                assert!(std::fs::metadata(&path).unwrap().len()<=FRAME_MAX_G2B18 as u64);
                let raw=std::fs::read(path).unwrap();
                assert!(raw.len()<=FRAME_MAX_G2B18);
                state=apply_wire_g2b18(&state,&raw,NTL_NOW_G2B20).unwrap();
            }
            let before=state.clone();
            let anchor=monetary_fingerprint_g2b16(&state);
            let mut inbox=NtlInboxG2B22::new(&state);
            let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            write_new_r32leg2a(&root.join("port.test"),
                listener.local_addr().unwrap().port().to_string().as_bytes());
            let running=Arc::new(AtomicBool::new(true));
            let counters=Arc::new([AtomicUsize::new(0),AtomicUsize::new(0),
                AtomicUsize::new(0),AtomicUsize::new(0)]);
            let (tx,rx)=mpsc::sync_channel(4);
            let flag=running.clone();
            let count=counters.clone();
            let poller=std::thread::spawn(move ||ntl_auto_poll_g2b26(base,peers,flag,count,tx));
            write_new_r32leg2a(&root.join("ready.test"),b"READY");
            let deadline=Instant::now()+Duration::from_secs(180);
            let mut added=0u64;
            let mut rejected=0u64;
            let mut served=0usize;
            loop {
                assert!(Instant::now()<deadline,"auto peer lifetime");
                for _ in 0..4 {
                    match rx.try_recv() {
                        Ok(raw)=>match ntl_merge_g2b24(&state,&mut inbox,&raw) {
                            Ok(n)=>added+=n as u64,
                            Err(_)=>rejected+=1,
                        },
                        Err(mpsc::TryRecvError::Empty)=>break,
                        Err(mpsc::TryRecvError::Disconnected)=>panic!("poller disconnected"),
                    }
                }
                let (mut s,peer)=match listener.accept() {
                    Ok(pair)=>pair,
                    Err(e) if e.kind()==ErrorKind::WouldBlock=>{
                        std::thread::sleep(Duration::from_millis(10));continue;
                    }
                    Err(e)=>panic!("accept: {}",e),
                };
                assert!(peer.ip().is_loopback());
                assert!(served<4096,"auto peer request bound");
                served+=1;
                s.set_nonblocking(false).unwrap();
                s.set_nodelay(true).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let request=match ntl_read_g2b22(&mut s,NTL_AUTO_PACKET_G2B26) {
                    Ok(raw)=>raw,
                    Err(_)=>{assert_eq!(&state,&before);continue;},
                };
                let mut stop=false;
                let reply=match request[0] {
                    b'H' if request.len()==1 || request.len()==33=>{
                        let snapshot=ntl_snapshot_g2b23(&inbox).unwrap();
                        let hash=ntl_snapshot_hash_g2b23(&snapshot);
                        if request.len()==33 && &request[1..]==&hash[..] {
                            vec![b'N']
                        } else {
                            let mut result=vec![b'D'];
                            result.extend_from_slice(&snapshot);
                            result
                        }
                    }
                    b'Q' if request.len()==1=>{
                        let mut result=std::process::id().to_be_bytes().to_vec();
                        result.extend_from_slice(&anchor);
                        for c in counters.iter() {
                            result.extend_from_slice(&(c.load(Relaxed) as u64).to_be_bytes());
                        }
                        result.extend_from_slice(&added.to_be_bytes());
                        result.extend_from_slice(&rejected.to_be_bytes());
                        result.extend_from_slice(&ntl_snapshot_g2b23(&inbox).unwrap());
                        result
                    }
                    // M only seeds a controlled fixture. No push command.
                    b'M'=>vec![ntl_merge_code_g2b25(&state,&mut inbox,&request[1..])],
                    b'S' if request.len()==1=>{stop=true;vec![0]},
                    _=>vec![10],
                };
                assert_eq!(&state,&before);
                let _=ntl_auto_write_g2b26(&mut s,&reply);
                if stop {break;}
            }
            running.store(false,Relaxed);
            poller.join().unwrap();
            assert_eq!(&state,&before);
            println!("G2B26_NTL_AUTO_WORKER_STATE_UNCHANGED_OK|PID={}",std::process::id());
        }

        struct NtlAutoPeerG2B26 {
            child:std::process::Child,
            port:u16,
            root:std::path::PathBuf,
        }

        impl Drop for NtlAutoPeerG2B26 {
            fn drop(&mut self) {let _=self.child.kill();let _=self.child.wait();}
        }

        impl NtlAutoPeerG2B26 {
            fn start(base:&std::path::Path,name:&str,peers:&str)->Self {
                use std::time::{Duration,Instant};
                let root=base.join(name);
                std::fs::create_dir_all(&root).unwrap();
                assert!(!root.join("port.test").exists() && !root.join("ready.test").exists());
                let child=std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("r32b5leg2b26_ntl_auto_worker").arg("--nocapture").arg("--test-threads=1")
                    .env("NOVBIT_G2B26_ROOT",&root).env("NOVBIT_G2B26_PEERS",peers).spawn().unwrap();
                let mut p=Self{child,port:0,root};
                let deadline=Instant::now()+Duration::from_secs(45);
                while std::fs::read(p.root.join("ready.test")).ok().as_deref()!=Some(b"READY".as_slice()) {
                    assert!(Instant::now()<deadline,"auto peer start timeout");
                    assert!(p.child.try_wait().unwrap().is_none(),"auto peer exited");
                    std::thread::sleep(Duration::from_millis(20));
                }
                p.port=std::fs::read_to_string(p.root.join("port.test")).unwrap().parse().unwrap();
                assert_ne!(p.port,0);
                p
            }

            fn call(&self,p:&[u8])->Vec<u8> {ntl_auto_call_g2b26(self.port,p).unwrap()}

            fn view(&self,state:&GuardedSettlement)->([u64;NTL_AUTO_STATS_G2B26],Vec<u8>) {
                let raw=self.call(b"Q");
                let offset=36+8*NTL_AUTO_STATS_G2B26;
                assert!(raw.len()>offset);
                assert_eq!(u32::from_be_bytes(raw[..4].try_into().unwrap()),self.child.id());
                assert_ne!(self.child.id(),std::process::id());
                assert_eq!(&raw[4..36],&monetary_fingerprint_g2b16(state)[..]);
                let mut stats=[0u64;NTL_AUTO_STATS_G2B26];
                for (i,c) in stats.iter_mut().enumerate() {
                    *c=u64::from_be_bytes(raw[36+8*i..44+8*i].try_into().unwrap());
                }
                let snapshot=raw[offset..].to_vec();
                assert!(ntl_restore_g2b23(state,&snapshot).is_ok());
                (stats,snapshot)
            }

            fn seed(&self,snapshot:&[u8]) {
                let mut m=vec![b'M'];m.extend_from_slice(snapshot);
                assert_eq!(self.call(&m),vec![1]);
            }

            fn crash(&mut self) {
                assert!(self.child.try_wait().unwrap().is_none());
                self.child.kill().unwrap();
                assert!(!self.child.wait().unwrap().success());
                // Keep stale port file until the controller has observed failure.
            }

            fn clear_endpoint(&self) {
                assert!(!self.root.as_os_str().is_empty());
                std::fs::remove_file(self.root.join("ready.test")).unwrap();
                std::fs::remove_file(self.root.join("port.test")).unwrap();
            }

            fn stop(&mut self) {
                use std::time::{Duration,Instant};
                assert_eq!(self.call(b"S"),vec![0]);
                let deadline=Instant::now()+Duration::from_secs(25);
                loop {
                    if let Some(s)=self.child.try_wait().unwrap() {assert!(s.success());break;}
                    assert!(Instant::now()<deadline,"auto peer stop timeout");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }

        fn ntl_wait_g2b26(mut ready:impl FnMut()->bool) {
            use std::time::{Duration,Instant};
            let deadline=Instant::now()+Duration::from_secs(35);
            while !ready() {
                assert!(Instant::now()<deadline,"automatic sync timeout");
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        #[test]
        fn r32b5leg2b26_ntl_ring_automatic_restart() {
            let dir=TempStoreR32LD::new();let root=&dir.0;
            let (state,a,b,_)=ntl_peer_fixture_g2b25(&root.join("blocks"));
            let before=state.clone();
            let mut x=NtlAutoPeerG2B26::start(root,"x","y");
            let mut y=NtlAutoPeerG2B26::start(root,"y","z");
            let mut z=NtlAutoPeerG2B26::start(root,"z","x");
            assert_ne!(x.child.id(),y.child.id());assert_ne!(x.child.id(),z.child.id());
            assert_ne!(y.child.id(),z.child.id());
            let empty=ntl_snapshot_g2b23(&NtlInboxG2B22::new(&state)).unwrap();
            assert_eq!(x.view(&state).1,empty);assert_eq!(y.view(&state).1,empty);
            assert_eq!(z.view(&state).1,empty);
            x.seed(&a);
            write_new_r32leg2a(&root.join("go.test"),b"GO");
            // Only observe. No command schedules or relays individual exchanges.
            ntl_wait_g2b26(||y.view(&state).1==a && z.view(&state).1==a);
            assert_eq!(x.view(&state).1,a);
            assert_eq!(y.view(&state).0[4],1);
            assert_eq!(z.view(&state).0[4],1);
            let failures=x.view(&state).0[1];
            y.crash();
            ntl_wait_g2b26(||x.view(&state).0[1]>failures);
            x.seed(&b);
            let complete=x.view(&state).1;
            assert_eq!(ntl_restore_g2b23(&state,&complete).unwrap().entries.len(),2);
            ntl_wait_g2b26(||z.view(&state).1==complete);
            y.clear_endpoint();
            let mut y2=NtlAutoPeerG2B26::start(root,"y","z");
            assert_ne!(y2.child.id(),x.child.id());assert_ne!(y2.child.id(),z.child.id());
            ntl_wait_g2b26(||y2.view(&state).1==complete);
            assert_eq!(y2.view(&state).0[4],2);
            assert_eq!(x.view(&state).1,complete);assert_eq!(z.view(&state).1,complete);
            // Wait for equal-digest polling, then ensure repeated polls
            // do not transfer the same snapshot or add entries again.
            let initial=[x.view(&state).0,y2.view(&state).0,z.view(&state).0];
            ntl_wait_g2b26(||x.view(&state).0[2]>=initial[0][2]+3 &&
                y2.view(&state).0[2]>=initial[1][2]+3 && z.view(&state).0[2]>=initial[2][2]+3);
            let stable=[x.view(&state).0,y2.view(&state).0,z.view(&state).0];
            ntl_wait_g2b26(||x.view(&state).0[2]>=stable[0][2]+3 &&
                y2.view(&state).0[2]>=stable[1][2]+3 && z.view(&state).0[2]>=stable[2][2]+3);
            let end=[x.view(&state).0,y2.view(&state).0,z.view(&state).0];
            for i in 0..3 {
                assert_eq!(end[i][3],stable[i][3],"redundant snapshot");
                assert_eq!(end[i][4],stable[i][4],"duplicate insertion");
                assert_eq!(end[i][5],0);
            }
            assert_eq!(x.view(&state).1,complete);assert_eq!(y2.view(&state).1,complete);
            assert_eq!(z.view(&state).1,complete);
            assert_eq!(&state,&before);
            x.stop();y2.stop();z.stop();
            println!("G2B26_NTL_AUTOMATIC_RING_LOSS_RECONNECT_DEDUP_OK");
        }

        #[test]
        fn r32b5leg2b26_ntl_automatic_conflict() {
            let dir=TempStoreR32LD::new();let root=&dir.0;
            let (state,a,b,c)=ntl_peer_fixture_g2b25(&root.join("blocks"));
            let before=state.clone();
            let mut x=NtlAutoPeerG2B26::start(root,"x","y");
            let mut y=NtlAutoPeerG2B26::start(root,"y","x");
            x.seed(&a);y.seed(&c);y.seed(&b);
            let sx=x.view(&state).1;let sy=y.view(&state).1;
            assert_ne!(sx,sy);
            write_new_r32leg2a(&root.join("go.test"),b"GO");
            ntl_wait_g2b26(||x.view(&state).0[5]>=1 && y.view(&state).0[5]>=1);
            let start_x=x.view(&state).0;let start_y=y.view(&state).0;
            ntl_wait_g2b26(||x.view(&state).0[2]>=start_x[2]+3 && y.view(&state).0[2]>=start_y[2]+3);
            let (ex,after_x)=x.view(&state);let (ey,after_y)=y.view(&state);
            assert_eq!(after_x,sx);assert_eq!(after_y,sy);
            assert_eq!(ex[4],0);assert_eq!(ey[4],0);
            assert_eq!(ex[5],start_x[5]);assert_eq!(ey[5],start_y[5]);
            assert_eq!(&state,&before);
            x.stop();y.stop();
            println!("G2B26_NTL_AUTOMATIC_CONFLICT_FAIL_CLOSED_NO_LOOP_OK");
        }

        // NTL-08: test-only four-process logical partition and healing over loopback.
        // Fixed peer names and temporary port files are a laboratory discovery
        // mechanism. No public networking, admission authority or finality.
        const NTL_AUTO_PACKET_G2B27:usize=NTL_SNAP_MAX_G2B23+128;
        const NTL_AUTO_STATS_G2B27:usize=7;

        fn ntl_auto_write_g2b27(s:&mut std::net::TcpStream,p:&[u8])->std::io::Result<()> {
            use std::io::{Write,Error,ErrorKind};
            if p.is_empty() || p.len()>NTL_AUTO_PACKET_G2B27 {
                return Err(Error::new(ErrorKind::InvalidData,"auto frame size"));
            }
            let n=u32::try_from(p.len()).map_err(|_|Error::new(ErrorKind::InvalidData,"length"))?;
            s.write_all(&n.to_be_bytes())?;
            s.write_all(p)
        }

        fn ntl_auto_call_g2b27(port:u16,p:&[u8])->std::io::Result<Vec<u8>> {
            let mut s=ntl_connect_g2b25(port)?;
            ntl_auto_write_g2b27(&mut s,p)?;
            ntl_read_g2b22(&mut s,NTL_AUTO_PACKET_G2B27)
        }

        // Pollers do not access the monetary state. They deliver bounded
        // candidate snapshots to the owning event loop for revalidation.
        // Digest equality is only a bandwidth optimization, not authentication.
        fn ntl_auto_poll_g2b27(
            base:std::path::PathBuf, own:String, peers:Vec<String>,
            running:std::sync::Arc<std::sync::atomic::AtomicBool>,
            counters:std::sync::Arc<[std::sync::atomic::AtomicUsize;5]>,
            tx:std::sync::mpsc::SyncSender<Vec<u8>>,
        ) {
            use std::sync::atomic::Ordering::Relaxed;
            use std::time::Duration;
            let mut cache=vec![None::<Id>;peers.len()];
            while running.load(Relaxed) {
                if !base.join("go.test").is_file() {
                    std::thread::sleep(Duration::from_millis(50));continue;
                }
                for (i,name) in peers.iter().enumerate() {
                    if !running.load(Relaxed) {return;}
                    // Only the two cross-group polling edges are gated.
                    // This is a logical harness partition, not OS isolation.
                    let cross=matches!(own.as_str(),"x"|"y")!=matches!(name.as_str(),"x"|"y");
                    if cross && !base.join("bridge.test").is_file() {
                        counters[4].fetch_add(1,Relaxed);
                        continue;
                    }
                    counters[0].fetch_add(1,Relaxed);
                    let port=std::fs::read_to_string(base.join(name).join("port.test"))
                        .ok().and_then(|v|v.parse::<u16>().ok()).filter(|p|*p!=0);
                    let mut request=vec![b'H'];
                    if let Some(hash)=cache[i] {request.extend_from_slice(&hash);}
                    let reply=port.and_then(|p|ntl_auto_call_g2b27(p,&request).ok());
                    match reply {
                        Some(ref r) if r.as_slice()==b"N" && cache[i].is_some()=>{
                            counters[2].fetch_add(1,Relaxed);
                        }
                        Some(r) if r.len()>1 && r[0]==b'D' && r.len()-1<=NTL_SNAP_MAX_G2B23=>{
                            let raw=r[1..].to_vec();
                            let hash=ntl_snapshot_hash_g2b23(&raw);
                            if cache[i]==Some(hash) {
                                counters[2].fetch_add(1,Relaxed);
                                continue;
                            }
                            // Bounded queue; cache only after successful enqueue.
                            match tx.try_send(raw) {
                                Ok(())=>{cache[i]=Some(hash);counters[3].fetch_add(1,Relaxed);}
                                Err(std::sync::mpsc::TrySendError::Full(_))=>{},
                                Err(std::sync::mpsc::TrySendError::Disconnected(_))=>return,
                            }
                        }
                        _=>{counters[1].fetch_add(1,Relaxed);}
                    }
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }

        #[test]
        fn r32b5leg2b27_ntl_auto_worker() {
            use std::io::ErrorKind;
            use std::sync::{Arc,mpsc,atomic::{AtomicBool,AtomicUsize,Ordering::Relaxed}};
            use std::time::{Duration,Instant};
            let root=match std::env::var_os("NOVBIT_G2B27_ROOT") {
                Some(p)=>std::path::PathBuf::from(p),None=>return,
            };
            let base=root.parent().unwrap().to_path_buf();
            let own=root.file_name().unwrap().to_str().unwrap();
            let peers:Vec<String>=std::env::var("NOVBIT_G2B27_PEERS").unwrap()
                .split(',').map(|p|p.to_owned()).collect();
            assert!(!peers.is_empty() && peers.len()<=2);
            assert!(peers.iter().all(|p|matches!(p.as_str(),"x"|"y"|"z"|"w") && p.as_str()!=own));
            let mut state=anchor_g2b16();
            for height in 1..=101 {
                let path=base.join("blocks").join(format!("block-{}.test",height));
                assert!(std::fs::metadata(&path).unwrap().len()<=FRAME_MAX_G2B18 as u64);
                let raw=std::fs::read(path).unwrap();
                assert!(raw.len()<=FRAME_MAX_G2B18);
                state=apply_wire_g2b18(&state,&raw,NTL_NOW_G2B20).unwrap();
            }
            let before=state.clone();
            let anchor=monetary_fingerprint_g2b16(&state);
            let mut inbox=NtlInboxG2B22::new(&state);
            let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            write_new_r32leg2a(&root.join("port.test"),
                listener.local_addr().unwrap().port().to_string().as_bytes());
            let running=Arc::new(AtomicBool::new(true));
            let counters=Arc::new([AtomicUsize::new(0),AtomicUsize::new(0),
                AtomicUsize::new(0),AtomicUsize::new(0),AtomicUsize::new(0)]);
            let (tx,rx)=mpsc::sync_channel(4);
            let flag=running.clone();
            let count=counters.clone();
            let own=own.to_owned();
            let poller=std::thread::spawn(move ||ntl_auto_poll_g2b27(base,own,peers,flag,count,tx));
            write_new_r32leg2a(&root.join("ready.test"),b"READY");
            let deadline=Instant::now()+Duration::from_secs(240);
            let mut added=0u64;
            let mut rejected=0u64;
            let mut served=0usize;
            loop {
                assert!(Instant::now()<deadline,"auto peer lifetime");
                for _ in 0..4 {
                    match rx.try_recv() {
                        Ok(raw)=>match ntl_merge_g2b24(&state,&mut inbox,&raw) {
                            Ok(n)=>added+=n as u64,
                            Err(_)=>rejected+=1,
                        },
                        Err(mpsc::TryRecvError::Empty)=>break,
                        Err(mpsc::TryRecvError::Disconnected)=>panic!("poller disconnected"),
                    }
                }
                let (mut s,peer)=match listener.accept() {
                    Ok(pair)=>pair,
                    Err(e) if e.kind()==ErrorKind::WouldBlock=>{
                        std::thread::sleep(Duration::from_millis(10));continue;
                    }
                    Err(e)=>panic!("accept: {}",e),
                };
                assert!(peer.ip().is_loopback());
                assert!(served<4096,"auto peer request bound");
                served+=1;
                s.set_nonblocking(false).unwrap();
                s.set_nodelay(true).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let request=match ntl_read_g2b22(&mut s,NTL_AUTO_PACKET_G2B27) {
                    Ok(raw)=>raw,
                    Err(_)=>{assert_eq!(&state,&before);continue;},
                };
                let mut stop=false;
                let reply=match request[0] {
                    b'H' if request.len()==1 || request.len()==33=>{
                        let snapshot=ntl_snapshot_g2b23(&inbox).unwrap();
                        let hash=ntl_snapshot_hash_g2b23(&snapshot);
                        if request.len()==33 && &request[1..]==&hash[..] {
                            vec![b'N']
                        } else {
                            let mut result=vec![b'D'];
                            result.extend_from_slice(&snapshot);
                            result
                        }
                    }
                    b'Q' if request.len()==1=>{
                        let mut result=std::process::id().to_be_bytes().to_vec();
                        result.extend_from_slice(&anchor);
                        for c in counters.iter() {
                            result.extend_from_slice(&(c.load(Relaxed) as u64).to_be_bytes());
                        }
                        result.extend_from_slice(&added.to_be_bytes());
                        result.extend_from_slice(&rejected.to_be_bytes());
                        result.extend_from_slice(&ntl_snapshot_g2b23(&inbox).unwrap());
                        result
                    }
                    // M only seeds a controlled fixture. No push command.
                    b'M'=>vec![ntl_merge_code_g2b25(&state,&mut inbox,&request[1..])],
                    b'S' if request.len()==1=>{stop=true;vec![0]},
                    _=>vec![10],
                };
                assert_eq!(&state,&before);
                let _=ntl_auto_write_g2b27(&mut s,&reply);
                if stop {break;}
            }
            running.store(false,Relaxed);
            poller.join().unwrap();
            assert_eq!(&state,&before);
            println!("G2B27_NTL_PARTITION_WORKER_STATE_UNCHANGED_OK|PID={}",std::process::id());
        }

        struct NtlAutoPeerG2B27 {
            child:std::process::Child,
            port:u16,
            root:std::path::PathBuf,
        }

        impl Drop for NtlAutoPeerG2B27 {
            fn drop(&mut self) {let _=self.child.kill();let _=self.child.wait();}
        }

        impl NtlAutoPeerG2B27 {
            fn start(base:&std::path::Path,name:&str,peers:&str)->Self {
                use std::time::{Duration,Instant};
                let root=base.join(name);
                std::fs::create_dir_all(&root).unwrap();
                assert!(!root.join("port.test").exists() && !root.join("ready.test").exists());
                let child=std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("r32b5leg2b27_ntl_auto_worker").arg("--nocapture").arg("--test-threads=1")
                    .env("NOVBIT_G2B27_ROOT",&root).env("NOVBIT_G2B27_PEERS",peers).spawn().unwrap();
                let mut p=Self{child,port:0,root};
                let deadline=Instant::now()+Duration::from_secs(45);
                while std::fs::read(p.root.join("ready.test")).ok().as_deref()!=Some(b"READY".as_slice()) {
                    assert!(Instant::now()<deadline,"auto peer start timeout");
                    assert!(p.child.try_wait().unwrap().is_none(),"auto peer exited");
                    std::thread::sleep(Duration::from_millis(20));
                }
                p.port=std::fs::read_to_string(p.root.join("port.test")).unwrap().parse().unwrap();
                assert_ne!(p.port,0);
                p
            }

            fn call(&self,p:&[u8])->Vec<u8> {ntl_auto_call_g2b27(self.port,p).unwrap()}

            fn view(&self,state:&GuardedSettlement)->([u64;NTL_AUTO_STATS_G2B27],Vec<u8>) {
                let raw=self.call(b"Q");
                let offset=36+8*NTL_AUTO_STATS_G2B27;
                assert!(raw.len()>offset);
                assert_eq!(u32::from_be_bytes(raw[..4].try_into().unwrap()),self.child.id());
                assert_ne!(self.child.id(),std::process::id());
                assert_eq!(&raw[4..36],&monetary_fingerprint_g2b16(state)[..]);
                let mut stats=[0u64;NTL_AUTO_STATS_G2B27];
                for (i,c) in stats.iter_mut().enumerate() {
                    *c=u64::from_be_bytes(raw[36+8*i..44+8*i].try_into().unwrap());
                }
                let snapshot=raw[offset..].to_vec();
                assert!(ntl_restore_g2b23(state,&snapshot).is_ok());
                (stats,snapshot)
            }

            fn seed(&self,snapshot:&[u8]) {
                let mut m=vec![b'M'];m.extend_from_slice(snapshot);
                assert_eq!(self.call(&m),vec![1]);
            }

            fn stop(&mut self) {
                use std::time::{Duration,Instant};
                assert_eq!(self.call(b"S"),vec![0]);
                let deadline=Instant::now()+Duration::from_secs(25);
                loop {
                    if let Some(s)=self.child.try_wait().unwrap() {assert!(s.success());break;}
                    assert!(Instant::now()<deadline,"auto peer stop timeout");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }

        fn ntl_wait_g2b27(mut ready:impl FnMut()->bool) {
            use std::time::{Duration,Instant};
            let deadline=Instant::now()+Duration::from_secs(45);
            while !ready() {
                assert!(Instant::now()<deadline,"automatic sync timeout");
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        // Two groups: x <-> y | z <-> w. Only y <-> z is cut.
        #[test]
        fn r32b5leg2b27_ntl_partition_compatible() {
            let dir=TempStoreR32LD::new();let root=&dir.0;
            let (state,a,b,_)=ntl_peer_fixture_g2b25(&root.join("blocks"));
            let before=state.clone();
            let mut expected=ntl_restore_g2b23(&state,&a).unwrap();
            assert_eq!(ntl_merge_g2b24(&state,&mut expected,&b).unwrap(),1);
            let union=ntl_snapshot_g2b23(&expected).unwrap();
            assert_eq!(expected.entries.len(),2);
            let mut x=NtlAutoPeerG2B27::start(root,"x","y");
            let mut y=NtlAutoPeerG2B27::start(root,"y","x,z");
            let mut z=NtlAutoPeerG2B27::start(root,"z","w,y");
            let mut w=NtlAutoPeerG2B27::start(root,"w","z");
            let pids=[x.child.id(),y.child.id(),z.child.id(),w.child.id()];
            for i in 0..4 {for j in i+1..4 {assert_ne!(pids[i],pids[j]);}}
            let empty=ntl_snapshot_g2b23(&NtlInboxG2B22::new(&state)).unwrap();
            for p in [&x,&y,&z,&w] {assert_eq!(p.view(&state).1,empty);}
            x.seed(&a);w.seed(&b);
            write_new_r32leg2a(&root.join("go.test"),b"GO");
            ntl_wait_g2b27(||y.view(&state).1==a && z.view(&state).1==b &&
                y.view(&state).0[4]>=3 && z.view(&state).0[4]>=3);
            assert_eq!(x.view(&state).1,a);assert_eq!(y.view(&state).1,a);
            assert_eq!(z.view(&state).1,b);assert_eq!(w.view(&state).1,b);
            assert_eq!(y.view(&state).0[5],1);assert_eq!(z.view(&state).0[5],1);
            assert!(!root.join("bridge.test").exists());
            write_new_r32leg2a(&root.join("bridge.test"),b"OPEN");
            ntl_wait_g2b27(||[&x,&y,&z,&w].iter().all(|p|p.view(&state).1==union));
            let peers=[&x,&y,&z,&w];
            let initial:Vec<_>=peers.iter().map(|p|p.view(&state).0).collect();
            ntl_wait_g2b27(||peers.iter().enumerate().all(|(i,p)|p.view(&state).0[2]>=initial[i][2]+3));
            let stable:Vec<_>=peers.iter().map(|p|p.view(&state).0).collect();
            ntl_wait_g2b27(||peers.iter().enumerate().all(|(i,p)|p.view(&state).0[2]>=stable[i][2]+3));
            for (i,p) in peers.iter().enumerate() {
                let (stats,raw)=p.view(&state);
                assert_eq!(raw,union);
                assert_eq!(stats[3],stable[i][3]);
                assert_eq!(stats[5],stable[i][5]);
                assert_eq!(stats[6],0);
            }
            assert_eq!(&state,&before);
            x.stop();y.stop();z.stop();w.stop();
            println!("G2B27_NTL_FOUR_PEERS_PARTITION_HEAL_CANONICAL_OK");
        }

        #[test]
        fn r32b5leg2b27_ntl_partition_conflicting() {
            let dir=TempStoreR32LD::new();let root=&dir.0;
            let (state,a,b,c)=ntl_peer_fixture_g2b25(&root.join("blocks"));
            let before=state.clone();
            let mut x=NtlAutoPeerG2B27::start(root,"x","y");
            let mut y=NtlAutoPeerG2B27::start(root,"y","x,z");
            let mut z=NtlAutoPeerG2B27::start(root,"z","w,y");
            let mut w=NtlAutoPeerG2B27::start(root,"w","z");
            x.seed(&a);w.seed(&c);w.seed(&b);
            let right=w.view(&state).1;
            assert_eq!(ntl_restore_g2b23(&state,&right).unwrap().entries.len(),2);
            write_new_r32leg2a(&root.join("go.test"),b"GO");
            ntl_wait_g2b27(||y.view(&state).1==a && z.view(&state).1==right &&
                y.view(&state).0[4]>=3 && z.view(&state).0[4]>=3);
            assert_eq!(x.view(&state).1,a);assert_eq!(w.view(&state).1,right);
            for p in [&x,&y,&z,&w] {assert_eq!(p.view(&state).0[6],0);}
            let initial_y=y.view(&state).0;let initial_z=z.view(&state).0;
            write_new_r32leg2a(&root.join("bridge.test"),b"OPEN");
            ntl_wait_g2b27(||y.view(&state).0[6]>initial_y[6] && z.view(&state).0[6]>initial_z[6]);
            let stable_y=y.view(&state).0;let stable_z=z.view(&state).0;
            ntl_wait_g2b27(||y.view(&state).0[2]>=stable_y[2]+6 &&
                z.view(&state).0[2]>=stable_z[2]+6);
            let (ey,raw_y)=y.view(&state);let (ez,raw_z)=z.view(&state);
            assert_eq!(raw_y,a);assert_eq!(raw_z,right);
            assert_eq!(ey[5],initial_y[5]);assert_eq!(ez[5],initial_z[5]);
            assert_eq!(ey[6],stable_y[6]);assert_eq!(ez[6],stable_z[6]);
            assert_eq!(x.view(&state).1,a);assert_eq!(w.view(&state).1,right);
            assert_eq!(&state,&before);
            x.stop();y.stop();z.stop();w.stop();
            println!("G2B27_NTL_PARTITION_CONFLICT_ATOMIC_NO_WINNER_OK");
        }

        // G2B28 / NTL-Q01: test-only bounded local quarantine.
        // Candidates are verified against one canonical state, never settled.
        // Convergence is conditional on equal anchors, candidate sets and limits.
        // No public relay, privacy proof, quorum, reservation or finality.
        const NTL_Q_MAX_G2B28:usize=8;
        #[derive(Debug,PartialEq,Eq)]
        enum NtlQErrorG2B28 { Invalid, Stale, Full }

        #[derive(Debug,Clone,PartialEq,Eq)]
        struct NtlQEntryG2B28 {
            inputs:Vec<Id>,
            outputs:Vec<Id>,
            receipt:Vec<u8>,
        }

        #[derive(Debug,Clone,PartialEq,Eq)]
        struct NtlQPoolG2B28 {
            anchor:Id,
            limit:usize,
            entries:std::collections::BTreeMap<Id,NtlQEntryG2B28>,
        }

        impl NtlQPoolG2B28 {
            fn new(state:&GuardedSettlement,limit:usize)->Self {
                assert!(limit>0 && limit<=NTL_Q_MAX_G2B28);
                Self {anchor:monetary_fingerprint_g2b16(state),limit,entries:Default::default()}
            }

            // All-or-nothing on malformed, stale or oversized batches. Valid
            // conflicting candidates are retained, not used to select a winner.
            fn merge(&mut self,state:&GuardedSettlement,receipts:&[Vec<u8>])
                ->Result<(),NtlQErrorG2B28>
            {
                use self::NtlQErrorG2B28::*;
                if self.anchor!=monetary_fingerprint_g2b16(state) {return Err(Stale);}
                if receipts.len()>NTL_Q_MAX_G2B28 {return Err(Full);}
                let mut next=self.entries.clone();
                for receipt in receipts {
                    let tx=match ntl_verify_g2b21(state,receipt) {
                        Ok(tx)=>tx,
                        Err(NtlReceiptErrorG2B21::Stale)=>return Err(Stale),
                        Err(_)=>return Err(Invalid),
                    };
                    let id=tx.intent().intent_id().map_err(|_|Invalid)?;
                    let mut inputs=tx.intent().inputs().to_vec();
                    let mut outputs:Vec<Id>=tx.intent().output_records()
                        .map_err(|_|Invalid)?.iter().map(|r|r.id).collect();
                    inputs.sort();outputs.sort();
                    if let Some(old)=next.get_mut(&id) {
                        if old.inputs!=inputs || old.outputs!=outputs {return Err(Invalid);}
                        // For alternative valid encodings of the same intent,
                        // keep a deterministic representative, not a second spend.
                        if receipt.as_slice()<old.receipt.as_slice() {old.receipt=receipt.clone();}
                    } else {
                        if next.len()>=self.limit {return Err(Full);}
                        next.insert(id,NtlQEntryG2B28{inputs,outputs,receipt:receipt.clone()});
                    }
                }
                self.entries=next;
                Ok(())
            }

            // A complete set of observed conflicts for this LOCAL candidate set.
            // Both sides are marked, including transitive conflict components.
            // Absence of known conflicts is not evidence of global uniqueness.
            fn partition(&self,state:&GuardedSettlement)->Result<(Vec<Id>,Vec<Id>),NtlQErrorG2B28> {
                if self.anchor!=monetary_fingerprint_g2b16(state) {return Err(NtlQErrorG2B28::Stale);}
                let mut blocked=std::collections::BTreeSet::new();
                for (id,a) in &self.entries {
                    for (other,b) in &self.entries {
                        if id>=other {continue;}
                        if a.inputs.iter().any(|i|b.inputs.contains(i)) ||
                           a.outputs.iter().any(|o|b.outputs.contains(o)) {
                            blocked.insert(*id);blocked.insert(*other);
                        }
                    }
                }
                let allowed=self.entries.keys().filter(|id|!blocked.contains(*id)).copied().collect();
                Ok((allowed,blocked.into_iter().collect()))
            }

            fn rebase(&mut self,state:&GuardedSettlement) {
                let anchor=monetary_fingerprint_g2b16(state);
                if anchor!=self.anchor {self.entries.clear();self.anchor=anchor;}
            }
        }

        #[test]
        fn r32b5leg2b28_ntl_q_selective() {
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let c=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let aid=f.txs[0].intent().intent_id().unwrap();
            let bid=f.conflict.intent().intent_id().unwrap();
            let cid=f.txs[1].intent().intent_id().unwrap();
            let mut q=NtlQPoolG2B28::new(&f.state,8);
            q.merge(&f.state,&[a.clone()]).unwrap();
            assert_eq!(q.partition(&f.state).unwrap(),(vec![aid],vec![]));
            q.merge(&f.state,&[b.clone(),c]).unwrap();
            let mut blocked=vec![aid,bid];blocked.sort();
            assert_eq!(q.partition(&f.state).unwrap(),(vec![cid],blocked));
            assert_eq!(ntl_conflict_g2b21(&f.state,&a,&b).unwrap(),f.txs[0].intent().inputs().to_vec());
            assert_eq!(&f.state,&before);
            println!("G2B28_NTL_Q_BOTH_CONFLICTS_QUARANTINED_INDEPENDENT_OK");
        }

        #[test]
        fn r32b5leg2b28_ntl_q_convergence() {
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let c=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let mut reference=NtlQPoolG2B28::new(&f.state,8);
            reference.merge(&f.state,&[a.clone(),b.clone(),c.clone()]).unwrap();
            for order in [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]] {
                let mut local=NtlQPoolG2B28::new(&f.state,8);
                let items=[&a,&b,&c];
                for i in order {
                    local.merge(&f.state,std::slice::from_ref(items[i])).unwrap();
                }
                assert_eq!(local,reference);
                local.merge(&f.state,&[a.clone(),b.clone(),c.clone()]).unwrap();
                assert_eq!(local,reference);
                assert_eq!(local.partition(&f.state).unwrap(),reference.partition(&f.state).unwrap());
            }
            assert_eq!(&f.state,&before);
            println!("G2B28_NTL_Q_ORDER_REPLAY_CONVERGENCE_OK");
        }

        #[test]
        fn r32b5leg2b28_ntl_q_invalid_capacity() {
            use self::NtlQErrorG2B28::*;
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let c=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let mut q=NtlQPoolG2B28::new(&f.state,2);
            q.merge(&f.state,&[a.clone()]).unwrap();
            let saved=q.clone();
            let mut corrupt=b.clone();corrupt[0]^=1;
            assert_eq!(q.merge(&f.state,&[c.clone(),corrupt]),Err(Invalid));
            assert_eq!(q,saved);
            assert_eq!(q.merge(&f.state,&[b.clone(),c]),Err(Full));
            assert_eq!(q,saved);
            assert_eq!(q.merge(&f.state,&vec![a.clone();9]),Err(Full));
            assert_eq!(q,saved);
            q.merge(&f.state,&[b]).unwrap();
            assert_eq!(q.partition(&f.state).unwrap().0.len(),0);
            assert_eq!(q.partition(&f.state).unwrap().1.len(),2);
            assert_eq!(&f.state,&before);
            println!("G2B28_NTL_Q_INVALID_CAPACITY_ROLLBACK_OK");
        }

        #[test]
        fn r32b5leg2b28_ntl_q_change_anchor() {
            let f=ntl_fixture_g2b20();
            let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let c=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let mut q=NtlQPoolG2B28::new(&f.state,8);
            q.merge(&f.state,&[a.clone(),b.clone(),c.clone()]).unwrap();
            let block=signed_block_g2b15(&f.state,102,std::slice::from_ref(&f.txs[0]),&f.reward);
            let next=apply_wire_g2b18(&f.state,&pack_g2b15(&block).unwrap(),NTL_NOW_G2B20).unwrap();
            let saved=q.clone();
            assert_eq!(q.merge(&next,&[c.clone()]),Err(NtlQErrorG2B28::Stale));
            assert_eq!(q,saved);
            assert_eq!(q.partition(&next),Err(NtlQErrorG2B28::Stale));
            q.rebase(&next);
            assert!(q.entries.is_empty());
            assert_eq!(q.merge(&next,&[a,b,c]),Err(NtlQErrorG2B28::Stale));
            let fresh=ntl_issue_g2b21(&next,&f.txs[1]).unwrap();
            let next_before=next.clone();
            q.merge(&next,&[fresh]).unwrap();
            assert_eq!(q.partition(&next).unwrap(),(vec![f.txs[1].intent().intent_id().unwrap()],vec![]));
            assert_eq!(&next,&next_before);
            assert_eq!(&f.state,&before);
            println!("G2B28_NTL_Q_ANCHOR_CHANGE_FAIL_CLOSED_OK");
        }

        // NTL-Q02: test-only canonical transport of bounded candidates.
        // Quarantine is independently derived; never trust a remote status.
        const NTL_Q_MAGIC_G2B29:&[u8]=b"NOVBIT/TEST/NTL-Q/SNAPSHOT/V1";
        const NTL_Q_MAX_WIRE_G2B29:usize=NTL_Q_MAGIC_G2B29.len()+32+4+
            NTL_Q_MAX_G2B28*(4+NTL_FRAME_G2B22)+32;

        fn ntl_q_digest_g2b29(raw:&[u8])->Id {
            let mut h=sha2::Sha256::new();
            h.update(b"NOVBIT/TEST/NTL-Q/SNAPSHOT/CHECKSUM/V1");
            h.update(raw);
            h.finalize().into()
        }

        fn ntl_q_snapshot_g2b29(q:&NtlQPoolG2B28)->Vec<u8> {
            assert!(q.entries.len()<=NTL_Q_MAX_G2B28);
            let mut raw=NTL_Q_MAGIC_G2B29.to_vec();
            raw.extend_from_slice(&q.anchor);
            raw.extend_from_slice(&(q.entries.len() as u32).to_be_bytes());
            for e in q.entries.values() {
                assert!(e.receipt.len()>0 && e.receipt.len()<=NTL_FRAME_G2B22);
                raw.extend_from_slice(&(e.receipt.len() as u32).to_be_bytes());
                raw.extend_from_slice(&e.receipt);
            }
            let digest=ntl_q_digest_g2b29(&raw);
            raw.extend_from_slice(&digest);
            assert!(raw.len()<=NTL_Q_MAX_WIRE_G2B29);
            raw
        }

        fn ntl_q_restore_g2b29(state:&GuardedSettlement,raw:&[u8])
            ->Result<NtlQPoolG2B28,NtlQErrorG2B28>
        {
            use self::NtlQErrorG2B28::*;
            let n=NTL_Q_MAGIC_G2B29.len();
            if raw.len()<n+68 || raw.len()>NTL_Q_MAX_WIRE_G2B29 ||
               !raw.starts_with(NTL_Q_MAGIC_G2B29) {return Err(Invalid);}
            let end=raw.len()-32;
            if &ntl_q_digest_g2b29(&raw[..end])[..]!=&raw[end..] {return Err(Invalid);}
            if &raw[n..n+32]!=&monetary_fingerprint_g2b16(state)[..] {return Err(Stale);}
            let count=u32::from_be_bytes(raw[n+32..n+36].try_into().map_err(|_|Invalid)?) as usize;
            if count>NTL_Q_MAX_G2B28 {return Err(Full);}
            let mut cursor=n+36;
            let mut receipts=Vec::new();
            for _ in 0..count {
                let next=cursor.checked_add(4).ok_or(Invalid)?;
                if next>end {return Err(Invalid);}
                let len=u32::from_be_bytes(raw[cursor..next].try_into().map_err(|_|Invalid)?) as usize;
                if len==0 || len>NTL_FRAME_G2B22 {return Err(Invalid);}
                cursor=next.checked_add(len).ok_or(Invalid)?;
                if cursor>end {return Err(Invalid);}
                receipts.push(raw[next..cursor].to_vec());
            }
            if cursor!=end {return Err(Invalid);}
            let mut q=NtlQPoolG2B28::new(state,NTL_Q_MAX_G2B28);
            q.merge(state,&receipts)?;
            // Reject duplicates, alternate ordering, and non-canonical bytes.
            if ntl_q_snapshot_g2b29(&q).as_slice()!=raw {return Err(Invalid);}
            Ok(q)
        }

        fn ntl_q_merge_g2b29(state:&GuardedSettlement,q:&mut NtlQPoolG2B28,raw:&[u8])
            ->Result<usize,NtlQErrorG2B28>
        {
            let remote=ntl_q_restore_g2b29(state,raw)?;
            let receipts:Vec<_>=remote.entries.into_values().map(|e|e.receipt).collect();
            let before=q.entries.len();
            q.merge(state,&receipts)?;
            Ok(q.entries.len()-before)
        }

        fn ntl_q_merge_code_g2b29(state:&GuardedSettlement,q:&mut NtlQPoolG2B28,raw:&[u8])->u8 {
            match ntl_q_merge_g2b29(state,q,raw) {
                Ok(n)=>n as u8,
                Err(NtlQErrorG2B28::Invalid)=>10,
                Err(NtlQErrorG2B28::Stale)=>11,
                Err(NtlQErrorG2B28::Full)=>13,
            }
        }

        fn ntl_q_convert_g2b29(state:&GuardedSettlement,old:&[u8])->NtlQPoolG2B28 {
            let inbox=ntl_restore_g2b23(state,old).unwrap();
            let receipts:Vec<_>=inbox.entries.into_values().map(|(_,r)|r).collect();
            let mut q=NtlQPoolG2B28::new(state,NTL_Q_MAX_G2B28);
            q.merge(state,&receipts).unwrap();
            q
        }

        #[test]
        fn r32b5leg2b29_ntl_q_wire_bounds() {
            let f=ntl_fixture_g2b20();
            let old=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let mut q=NtlQPoolG2B28::new(&f.state,8);
            q.merge(&f.state,&[a,b]).unwrap();
            let bytes=ntl_q_snapshot_g2b29(&q);
            assert_eq!(ntl_q_restore_g2b29(&f.state,&bytes).unwrap(),q);
            let mut local=NtlQPoolG2B28::new(&f.state,8);
            let saved=local.clone();
            let mut malformed=bytes.clone();malformed[0]^=1;
            assert!(ntl_q_merge_g2b29(&f.state,&mut local,&malformed).is_err());
            assert!(ntl_q_merge_g2b29(&f.state,&mut local,&bytes[..bytes.len()-1]).is_err());
            // Alter the count and recompute checksum: still rejected.
            let mut forged=bytes[..bytes.len()-32].to_vec();
            let at=NTL_Q_MAGIC_G2B29.len()+32;
            forged[at..at+4].copy_from_slice(&9u32.to_be_bytes());
            let sum=ntl_q_digest_g2b29(&forged);forged.extend_from_slice(&sum);
            assert_eq!(ntl_q_merge_g2b29(&f.state,&mut local,&forged),Err(NtlQErrorG2B28::Full));
            assert_eq!(local,saved);
            assert_eq!(ntl_q_merge_g2b29(&f.state,&mut local,&bytes).unwrap(),2);
            assert_eq!(ntl_q_merge_g2b29(&f.state,&mut local,&bytes).unwrap(),0);
            assert_eq!(local,q);
            assert_eq!(&f.state,&old);
            println!("G2B29_NTL_Q_WIRE_REJECT_ATOMIC_REPLAY_OK");
        }

        // NTL-Q02: test-only quarantine synchronization over four loopback processes.
        // Fixed peer names and temporary port files are a laboratory discovery
        // mechanism. No public networking, admission authority or finality.
        const NTL_AUTO_PACKET_G2B29:usize=NTL_Q_MAX_WIRE_G2B29+128;
        const NTL_AUTO_STATS_G2B29:usize=7;

        fn ntl_auto_write_g2b29(s:&mut std::net::TcpStream,p:&[u8])->std::io::Result<()> {
            use std::io::{Write,Error,ErrorKind};
            if p.is_empty() || p.len()>NTL_AUTO_PACKET_G2B29 {
                return Err(Error::new(ErrorKind::InvalidData,"auto frame size"));
            }
            let n=u32::try_from(p.len()).map_err(|_|Error::new(ErrorKind::InvalidData,"length"))?;
            s.write_all(&n.to_be_bytes())?;
            s.write_all(p)
        }

        fn ntl_auto_call_g2b29(port:u16,p:&[u8])->std::io::Result<Vec<u8>> {
            let mut s=ntl_connect_g2b25(port)?;
            ntl_auto_write_g2b29(&mut s,p)?;
            ntl_read_g2b22(&mut s,NTL_AUTO_PACKET_G2B29)
        }

        // Pollers do not access the monetary state. They deliver bounded
        // candidate snapshots to the owning event loop for revalidation.
        // Digest equality is only a bandwidth optimization, not authentication.
        fn ntl_auto_poll_g2b29(
            base:std::path::PathBuf, own:String, peers:Vec<String>,
            running:std::sync::Arc<std::sync::atomic::AtomicBool>,
            counters:std::sync::Arc<[std::sync::atomic::AtomicUsize;5]>,
            tx:std::sync::mpsc::SyncSender<Vec<u8>>,
        ) {
            use std::sync::atomic::Ordering::Relaxed;
            use std::time::Duration;
            let mut cache=vec![None::<Id>;peers.len()];
            while running.load(Relaxed) {
                if !base.join("go.test").is_file() {
                    std::thread::sleep(Duration::from_millis(50));continue;
                }
                for (i,name) in peers.iter().enumerate() {
                    if !running.load(Relaxed) {return;}
                    // Only the two cross-group polling edges are gated.
                    // This is a logical harness partition, not OS isolation.
                    let cross=matches!(own.as_str(),"x"|"y")!=matches!(name.as_str(),"x"|"y");
                    if cross && !base.join("bridge.test").is_file() {
                        counters[4].fetch_add(1,Relaxed);
                        continue;
                    }
                    counters[0].fetch_add(1,Relaxed);
                    let port=std::fs::read_to_string(base.join(name).join("port.test"))
                        .ok().and_then(|v|v.parse::<u16>().ok()).filter(|p|*p!=0);
                    let mut request=vec![b'H'];
                    if let Some(hash)=cache[i] {request.extend_from_slice(&hash);}
                    let reply=port.and_then(|p|ntl_auto_call_g2b29(p,&request).ok());
                    match reply {
                        Some(ref r) if r.as_slice()==b"N" && cache[i].is_some()=>{
                            counters[2].fetch_add(1,Relaxed);
                        }
                        Some(r) if r.len()>1 && r[0]==b'D' && r.len()-1<=NTL_Q_MAX_WIRE_G2B29=>{
                            let raw=r[1..].to_vec();
                            let hash=ntl_q_digest_g2b29(&raw);
                            if cache[i]==Some(hash) {
                                counters[2].fetch_add(1,Relaxed);
                                continue;
                            }
                            // Bounded queue; cache only after successful enqueue.
                            match tx.try_send(raw) {
                                Ok(())=>{cache[i]=Some(hash);counters[3].fetch_add(1,Relaxed);}
                                Err(std::sync::mpsc::TrySendError::Full(_))=>{},
                                Err(std::sync::mpsc::TrySendError::Disconnected(_))=>return,
                            }
                        }
                        _=>{counters[1].fetch_add(1,Relaxed);}
                    }
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }

        #[test]
        fn r32b5leg2b29_ntl_q_auto_worker() {
            use std::io::ErrorKind;
            use std::sync::{Arc,mpsc,atomic::{AtomicBool,AtomicUsize,Ordering::Relaxed}};
            use std::time::{Duration,Instant};
            let root=match std::env::var_os("NOVBIT_G2B29_ROOT") {
                Some(p)=>std::path::PathBuf::from(p),None=>return,
            };
            let base=root.parent().unwrap().to_path_buf();
            let own=root.file_name().unwrap().to_str().unwrap();
            let peers:Vec<String>=std::env::var("NOVBIT_G2B29_PEERS").unwrap()
                .split(',').map(|p|p.to_owned()).collect();
            assert!(!peers.is_empty() && peers.len()<=2);
            assert!(peers.iter().all(|p|matches!(p.as_str(),"x"|"y"|"z"|"w") && p.as_str()!=own));
            let mut state=anchor_g2b16();
            for height in 1..=101 {
                let path=base.join("blocks").join(format!("block-{}.test",height));
                assert!(std::fs::metadata(&path).unwrap().len()<=FRAME_MAX_G2B18 as u64);
                let raw=std::fs::read(path).unwrap();
                assert!(raw.len()<=FRAME_MAX_G2B18);
                state=apply_wire_g2b18(&state,&raw,NTL_NOW_G2B20).unwrap();
            }
            let before=state.clone();
            let anchor=monetary_fingerprint_g2b16(&state);
            let mut inbox=NtlQPoolG2B28::new(&state,NTL_Q_MAX_G2B28);
            let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            write_new_r32leg2a(&root.join("port.test"),
                listener.local_addr().unwrap().port().to_string().as_bytes());
            let running=Arc::new(AtomicBool::new(true));
            let counters=Arc::new([AtomicUsize::new(0),AtomicUsize::new(0),
                AtomicUsize::new(0),AtomicUsize::new(0),AtomicUsize::new(0)]);
            let (tx,rx)=mpsc::sync_channel(4);
            let flag=running.clone();
            let count=counters.clone();
            let own=own.to_owned();
            let poller=std::thread::spawn(move ||ntl_auto_poll_g2b29(base,own,peers,flag,count,tx));
            write_new_r32leg2a(&root.join("ready.test"),b"READY");
            let deadline=Instant::now()+Duration::from_secs(240);
            let mut added=0u64;
            let mut rejected=0u64;
            let mut served=0usize;
            loop {
                assert!(Instant::now()<deadline,"auto peer lifetime");
                for _ in 0..4 {
                    match rx.try_recv() {
                        Ok(raw)=>match ntl_q_merge_g2b29(&state,&mut inbox,&raw) {
                            Ok(n)=>added+=n as u64,
                            Err(_)=>rejected+=1,
                        },
                        Err(mpsc::TryRecvError::Empty)=>break,
                        Err(mpsc::TryRecvError::Disconnected)=>panic!("poller disconnected"),
                    }
                }
                let (mut s,peer)=match listener.accept() {
                    Ok(pair)=>pair,
                    Err(e) if e.kind()==ErrorKind::WouldBlock=>{
                        std::thread::sleep(Duration::from_millis(10));continue;
                    }
                    Err(e)=>panic!("accept: {}",e),
                };
                assert!(peer.ip().is_loopback());
                assert!(served<4096,"auto peer request bound");
                served+=1;
                s.set_nonblocking(false).unwrap();
                s.set_nodelay(true).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let request=match ntl_read_g2b22(&mut s,NTL_AUTO_PACKET_G2B29) {
                    Ok(raw)=>raw,
                    Err(_)=>{assert_eq!(&state,&before);continue;},
                };
                let mut stop=false;
                let reply=match request[0] {
                    b'H' if request.len()==1 || request.len()==33=>{
                        let snapshot=ntl_q_snapshot_g2b29(&inbox);
                        let hash=ntl_q_digest_g2b29(&snapshot);
                        if request.len()==33 && &request[1..]==&hash[..] {
                            vec![b'N']
                        } else {
                            let mut result=vec![b'D'];
                            result.extend_from_slice(&snapshot);
                            result
                        }
                    }
                    b'Q' if request.len()==1=>{
                        let mut result=std::process::id().to_be_bytes().to_vec();
                        result.extend_from_slice(&anchor);
                        for c in counters.iter() {
                            result.extend_from_slice(&(c.load(Relaxed) as u64).to_be_bytes());
                        }
                        result.extend_from_slice(&added.to_be_bytes());
                        result.extend_from_slice(&rejected.to_be_bytes());
                        result.extend_from_slice(&ntl_q_snapshot_g2b29(&inbox));
                        result
                    }
                    b'P' if request.len()==1=>{
                        let (accepted,quarantined)=inbox.partition(&state).unwrap();
                        let mut result=vec![accepted.len() as u8,quarantined.len() as u8];
                        for id in accepted.iter().chain(quarantined.iter()) {result.extend_from_slice(id);}
                        result
                    }
                    // M only seeds a controlled fixture. No push command.
                    b'M'=>vec![ntl_q_merge_code_g2b29(&state,&mut inbox,&request[1..])],
                    b'S' if request.len()==1=>{stop=true;vec![0]},
                    _=>vec![10],
                };
                assert_eq!(&state,&before);
                let _=ntl_auto_write_g2b29(&mut s,&reply);
                if stop {break;}
            }
            running.store(false,Relaxed);
            poller.join().unwrap();
            assert_eq!(&state,&before);
            println!("G2B29_NTL_Q_WORKER_STATE_UNCHANGED_OK|PID={}",std::process::id());
        }

        struct NtlAutoPeerG2B29 {
            child:std::process::Child,
            port:u16,
            root:std::path::PathBuf,
        }

        impl Drop for NtlAutoPeerG2B29 {
            fn drop(&mut self) {let _=self.child.kill();let _=self.child.wait();}
        }

        impl NtlAutoPeerG2B29 {
            fn start(base:&std::path::Path,name:&str,peers:&str)->Self {
                use std::time::{Duration,Instant};
                let root=base.join(name);
                std::fs::create_dir_all(&root).unwrap();
                assert!(!root.join("port.test").exists() && !root.join("ready.test").exists());
                let child=std::process::Command::new(std::env::current_exe().unwrap())
                    .arg("r32b5leg2b29_ntl_q_auto_worker").arg("--nocapture").arg("--test-threads=1")
                    .env("NOVBIT_G2B29_ROOT",&root).env("NOVBIT_G2B29_PEERS",peers).spawn().unwrap();
                let mut p=Self{child,port:0,root};
                let deadline=Instant::now()+Duration::from_secs(45);
                while std::fs::read(p.root.join("ready.test")).ok().as_deref()!=Some(b"READY".as_slice()) {
                    assert!(Instant::now()<deadline,"auto peer start timeout");
                    assert!(p.child.try_wait().unwrap().is_none(),"auto peer exited");
                    std::thread::sleep(Duration::from_millis(20));
                }
                p.port=std::fs::read_to_string(p.root.join("port.test")).unwrap().parse().unwrap();
                assert_ne!(p.port,0);
                p
            }

            fn call(&self,p:&[u8])->Vec<u8> {ntl_auto_call_g2b29(self.port,p).unwrap()}

            fn view(&self,state:&GuardedSettlement)->([u64;NTL_AUTO_STATS_G2B29],Vec<u8>) {
                let raw=self.call(b"Q");
                let offset=36+8*NTL_AUTO_STATS_G2B29;
                assert!(raw.len()>offset);
                assert_eq!(u32::from_be_bytes(raw[..4].try_into().unwrap()),self.child.id());
                assert_ne!(self.child.id(),std::process::id());
                assert_eq!(&raw[4..36],&monetary_fingerprint_g2b16(state)[..]);
                let mut stats=[0u64;NTL_AUTO_STATS_G2B29];
                for (i,c) in stats.iter_mut().enumerate() {
                    *c=u64::from_be_bytes(raw[36+8*i..44+8*i].try_into().unwrap());
                }
                let snapshot=raw[offset..].to_vec();
                assert!(ntl_q_restore_g2b29(state,&snapshot).is_ok());
                (stats,snapshot)
            }

            fn seed(&self,snapshot:&[u8]) {
                let mut m=vec![b'M'];m.extend_from_slice(snapshot);
                assert_eq!(self.call(&m),vec![1]);
            }

            fn stop(&mut self) {
                use std::time::{Duration,Instant};
                assert_eq!(self.call(b"S"),vec![0]);
                let deadline=Instant::now()+Duration::from_secs(25);
                loop {
                    if let Some(s)=self.child.try_wait().unwrap() {assert!(s.success());break;}
                    assert!(Instant::now()<deadline,"auto peer stop timeout");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }

        fn ntl_wait_g2b29(mut ready:impl FnMut()->bool) {
            use std::time::{Duration,Instant};
            let deadline=Instant::now()+Duration::from_secs(45);
            while !ready() {
                assert!(Instant::now()<deadline,"automatic sync timeout");
                std::thread::sleep(Duration::from_millis(100));
            }
        }


        #[test]
        fn r32b5leg2b29_ntl_q_four_peer_heal() {
            let dir=TempStoreR32LD::new();let root=&dir.0;
            let (state,a,b,c)=ntl_peer_fixture_g2b25(&root.join("blocks"));
            let before=state.clone();
            let qa=ntl_q_convert_g2b29(&state,&a);
            let qb=ntl_q_convert_g2b29(&state,&b);
            let qc=ntl_q_convert_g2b29(&state,&c);
            let sa=ntl_q_snapshot_g2b29(&qa);
            let sb=ntl_q_snapshot_g2b29(&qb);
            let sc=ntl_q_snapshot_g2b29(&qc);
            let mut right=qc.clone();ntl_q_merge_g2b29(&state,&mut right,&sb).unwrap();
            let sr=ntl_q_snapshot_g2b29(&right);
            let mut full=qa.clone();ntl_q_merge_g2b29(&state,&mut full,&sr).unwrap();
            let union=ntl_q_snapshot_g2b29(&full);
            let (allowed,blocked)=full.partition(&state).unwrap();
            assert_eq!(allowed,qb.entries.keys().copied().collect::<Vec<_>>());
            let mut conflicts=vec![*qa.entries.keys().next().unwrap(),*qc.entries.keys().next().unwrap()];
            conflicts.sort();
            assert_eq!(blocked,conflicts);
            let mut x=NtlAutoPeerG2B29::start(root,"x","y");
            let mut y=NtlAutoPeerG2B29::start(root,"y","x,z");
            let mut z=NtlAutoPeerG2B29::start(root,"z","w,y");
            let mut w=NtlAutoPeerG2B29::start(root,"w","z");
            let pids=[x.child.id(),y.child.id(),z.child.id(),w.child.id()];
            for i in 0..4 {for j in i+1..4 {assert_ne!(pids[i],pids[j]);}}
            x.seed(&sa);w.seed(&sc);w.seed(&sb);
            write_new_r32leg2a(&root.join("go.test"),b"GO");
            ntl_wait_g2b29(||y.view(&state).1==sa && z.view(&state).1==sr &&
                y.view(&state).0[4]>=3 && z.view(&state).0[4]>=3);
            assert_eq!(x.view(&state).1,sa);assert_eq!(w.view(&state).1,sr);
            write_new_r32leg2a(&root.join("bridge.test"),b"OPEN");
            ntl_wait_g2b29(||[&x,&y,&z,&w].iter().all(|p|p.view(&state).1==union));
            let peers=[&x,&y,&z,&w];
            let mut classification=vec![allowed.len() as u8,blocked.len() as u8];
            for id in allowed.iter().chain(blocked.iter()) {classification.extend_from_slice(id);}
            let initial:Vec<_>=peers.iter().map(|p|p.view(&state).0).collect();
            ntl_wait_g2b29(||peers.iter().enumerate().all(|(i,p)|p.view(&state).0[2]>=initial[i][2]+3));
            let stable:Vec<_>=peers.iter().map(|p|p.view(&state).0).collect();
            ntl_wait_g2b29(||peers.iter().enumerate().all(|(i,p)|p.view(&state).0[2]>=stable[i][2]+3));
            for (i,p) in peers.iter().enumerate() {
                let (stats,raw)=p.view(&state);
                assert_eq!(raw,union);
                assert_eq!(p.call(b"P"),classification);
                assert_eq!(ntl_q_restore_g2b29(&state,&raw).unwrap().partition(&state).unwrap(),
                    (allowed.clone(),blocked.clone()));
                assert_eq!(stats[3],stable[i][3]);assert_eq!(stats[5],stable[i][5]);
                assert_eq!(stats[6],0);
            }
            assert_eq!(&state,&before);
            x.stop();y.stop();z.stop();w.stop();
            println!("G2B29_NTL_Q_FOUR_PEERS_HEAL_QUARANTINE_INDEPENDENT_OK");
        }

        // NOF-01 / G2B30: test-only arithmetic model of fixed denomination
        // offline tickets. Not a consensus lock, real signed voucher, secure
        // device, persistent wallet, or finality. Canonical height is an input
        // from the simulated authority, never a phone clock. Authentication is
        // deliberately outside this model; real ledger cross-check below.
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        enum NofStatusB30 { Locked, Redeemed(u8), Refunded }
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        struct NofTicketB30 { owner:u8, units:u64, expires:u64, status:NofStatusB30 }
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        struct NofReceiptB30 { serial:u64, owner:u8, units:u64, recipient:u8 }
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        enum NofErrorB30 { Invalid, Insufficient, Duplicate, Closed, Expired, TooEarly, Overflow }
        #[derive(Clone,Debug,PartialEq,Eq)]
        struct NofModelB30 {
            height:u64,
            online:std::collections::BTreeMap<u8,u64>,
            tickets:std::collections::BTreeMap<u64,NofTicketB30>,
        }
        impl NofModelB30 {
            fn new()->Self {
                let mut online=std::collections::BTreeMap::new();
                online.insert(1,1000);
                Self {height:100,online,tickets:Default::default()}
            }
            fn balance(&self,owner:u8)->u64 {self.online.get(&owner).copied().unwrap_or(0)}
            fn locked(&self)->u128 {self.tickets.values().filter(|t|t.status==NofStatusB30::Locked).map(|t|u128::from(t.units)).sum()}
            fn mass(&self)->u128 {self.locked()+self.online.values().map(|n|u128::from(*n)).sum::<u128>()}
            fn advance(&mut self, height:u64)->Result<(),NofErrorB30> {
                if height<self.height {return Err(NofErrorB30::Invalid);}
                self.height=height;Ok(())
            }
            fn lock(&mut self,serial:u64,owner:u8,units:u64,expires:u64)->Result<(),NofErrorB30> {
                use self::NofErrorB30::*;
                if serial==0 || owner==0 || units==0 || expires<=self.height {return Err(Invalid);}
                if self.tickets.contains_key(&serial) {return Err(Duplicate);}
                let remaining=self.balance(owner).checked_sub(units).ok_or(Insufficient)?;
                self.online.insert(owner,remaining);
                self.tickets.insert(serial,NofTicketB30 {owner,units,expires,status:NofStatusB30::Locked});
                Ok(())
            }
            fn online_send(&mut self,from:u8,to:u8,units:u64)->Result<(),NofErrorB30> {
                use self::NofErrorB30::*;
                if from==0 || to==0 || from==to || units==0 {return Err(Invalid);}
                let debit=self.balance(from).checked_sub(units).ok_or(Insufficient)?;
                let credit=self.balance(to).checked_add(units).ok_or(Overflow)?;
                self.online.insert(from,debit);self.online.insert(to,credit);Ok(())
            }
            // Offline observation alone changes no ledger state. A cloned or
            // malicious wallet may produce multiple provisional receipts.
            fn provisional(&self,serial:u64,owner:u8,recipient:u8)->Result<NofReceiptB30,NofErrorB30> {
                use self::NofErrorB30::*;
                let t=self.tickets.get(&serial).ok_or(Invalid)?;
                if owner!=t.owner || recipient==0 || recipient==owner {return Err(Invalid);}
                if t.status!=NofStatusB30::Locked {return Err(Closed);}
                if self.height>=t.expires {return Err(Expired);}
                Ok(NofReceiptB30 {serial,owner,units:t.units,recipient})
            }
            // Models an already-authorized canonical transition, not a way
            // to verify cryptographic authorization or select a global winner.
            fn settle(&mut self,r:NofReceiptB30)->Result<(),NofErrorB30> {
                use self::NofErrorB30::*;
                let t=*self.tickets.get(&r.serial).ok_or(Invalid)?;
                if r.owner!=t.owner || r.units!=t.units || r.recipient==0 || r.recipient==r.owner {return Err(Invalid);}
                if t.status!=NofStatusB30::Locked {return Err(Closed);}
                if self.height>=t.expires {return Err(Expired);}
                let credit=self.balance(r.recipient).checked_add(t.units).ok_or(Overflow)?;
                self.online.insert(r.recipient,credit);
                self.tickets.get_mut(&r.serial).unwrap().status=NofStatusB30::Redeemed(r.recipient);
                Ok(())
            }
            fn refund(&mut self,serial:u64,owner:u8)->Result<(),NofErrorB30> {
                use self::NofErrorB30::*;
                let t=*self.tickets.get(&serial).ok_or(Invalid)?;
                if owner!=t.owner {return Err(Invalid);}
                if t.status!=NofStatusB30::Locked {return Err(Closed);}
                if self.height<t.expires {return Err(TooEarly);}
                let credit=self.balance(owner).checked_add(t.units).ok_or(Overflow)?;
                self.online.insert(owner,credit);
                self.tickets.get_mut(&serial).unwrap().status=NofStatusB30::Refunded;
                Ok(())
            }
        }

        #[test]
        fn r32b5leg2b30_nof_funding() {
            use self::NofErrorB30::*;
            let mut s=NofModelB30::new();
            s.lock(11,1,100,120).unwrap();
            s.lock(12,1,50,120).unwrap();
            assert_eq!(s.balance(1),850);assert_eq!(s.locked(),150);assert_eq!(s.mass(),1000);
            let before=s.clone();
            assert_eq!(s.online_send(1,2,851),Err(Insufficient));
            assert_eq!(s.lock(13,1,851,120),Err(Insufficient));
            assert_eq!(s.lock(13,1,0,120),Err(Invalid));
            assert_eq!(s.lock(13,1,10,100),Err(Invalid));
            assert_eq!(s.lock(11,1,10,120),Err(Duplicate));
            assert_eq!(s,before);
            s.online_send(1,2,850).unwrap();
            assert_eq!(s.balance(1),0);assert_eq!(s.balance(2),850);assert_eq!(s.mass(),1000);
            println!("G2B30_NOF_MODEL_RESERVE_NO_ONLINE_OVERSPEND_OK");
        }
        #[test]
        fn r32b5leg2b30_nof_receipt_and_replay() {
            use self::NofErrorB30::*;
            let mut s=NofModelB30::new();s.lock(1,1,100,120).unwrap();
            let before=s.clone();let r=s.provisional(1,1,2).unwrap();
            assert_eq!(s,before);assert_eq!(s.balance(2),0);
            assert_eq!(s.provisional(1,3,2),Err(Invalid));
            assert_eq!(s.provisional(1,1,1),Err(Invalid));
            let wrong=NofReceiptB30 {units:101,..r};
            assert_eq!(s.settle(wrong),Err(Invalid));assert_eq!(s,before);
            s.settle(r).unwrap();assert_eq!(s.balance(2),100);assert_eq!(s.locked(),0);assert_eq!(s.mass(),1000);
            let before=s.clone();
            assert_eq!(s.settle(r),Err(Closed));assert_eq!(s.refund(1,1),Err(Closed));
            assert_eq!(s,before);
            assert_eq!(s.lock(1,1,100,120),Err(Duplicate));assert_eq!(s,before);
            println!("G2B30_NOF_MODEL_PROVISIONAL_SETTLEMENT_REPLAY_OK");
        }
        #[test]
        fn r32b5leg2b30_nof_independent_conflict() {
            use self::NofErrorB30::*;
            let mut s=NofModelB30::new();s.lock(1,1,100,120).unwrap();s.lock(2,1,30,120).unwrap();
            let a=s.clone();let b=s.clone();
            let ra=a.provisional(1,1,2).unwrap();let rb=b.provisional(1,1,3).unwrap();
            let independent=a.provisional(2,1,4).unwrap();
            assert_ne!(ra,rb);assert_eq!(a,b);assert_eq!(a,s);
            // Both orders are tested: model settlement order decides, not NTL
            // or receipt arrival. Neither isolated receipt proves uniqueness.
            for (first,second) in [(ra,rb),(rb,ra)] {
                let mut canonical=s.clone();canonical.settle(first).unwrap();
                let before=canonical.clone();assert_eq!(canonical.settle(second),Err(Closed));assert_eq!(canonical,before);
                canonical.settle(independent).unwrap();
                assert_eq!(canonical.balance(first.recipient),100);assert_eq!(canonical.balance(second.recipient),0);
                assert_eq!(canonical.balance(4),30);assert_eq!(canonical.locked(),0);assert_eq!(canonical.mass(),1000);
            }
            assert_eq!(s.locked(),130);assert_eq!(s.mass(),1000);
            println!("G2B30_NOF_MODEL_DOUBLE_SPEND_LIMIT_DEMONSTRATED_OK");
        }
        #[test]
        fn r32b5leg2b30_nof_expiry_refund() {
            use self::NofErrorB30::*;
            let mut s=NofModelB30::new();s.lock(1,1,100,120).unwrap();
            let receipt=s.provisional(1,1,2).unwrap();
            s.advance(119).unwrap();let before=s.clone();
            assert_eq!(s.refund(1,1),Err(TooEarly));assert_eq!(s.advance(118),Err(Invalid));assert_eq!(s,before);
            s.advance(120).unwrap();let before=s.clone();
            assert_eq!(s.settle(receipt),Err(Expired));assert_eq!(s.refund(1,2),Err(Invalid));assert_eq!(s,before);
            s.refund(1,1).unwrap();assert_eq!(s.balance(1),1000);assert_eq!(s.balance(2),0);assert_eq!(s.mass(),1000);
            let before=s.clone();assert_eq!(s.refund(1,1),Err(Closed));assert_eq!(s.settle(receipt),Err(Closed));assert_eq!(s,before);
            println!("G2B30_NOF_MODEL_EXPIRY_REFUND_ATOMIC_OK");
        }
        #[test]
        fn r32b5leg2b30_nof_ledger_crosscheck() {
            // Existing signed transaction and disposable native UTXO ledger.
            // This proves input consumption by an ordinary transfer only;
            // the reserve-specific lock rules remain in the model above.
            let f=ntl_fixture_g2b20();let before=f.state.clone();
            let a=ntl_issue_g2b21(&f.state,&f.txs[0]).unwrap();
            let b=ntl_issue_g2b21(&f.state,&f.conflict).unwrap();
            let independent=ntl_issue_g2b21(&f.state,&f.txs[1]).unwrap();
            let mut q=NtlQPoolG2B28::new(&f.state,8);
            q.merge(&f.state,&[a,b,independent]).unwrap();
            let (allowed,blocked)=q.partition(&f.state).unwrap();
            assert_eq!(allowed,vec![f.txs[1].intent().intent_id().unwrap()]);
            assert_eq!(blocked.len(),2);
            let mut ledger=f.state.money.ledger.clone();
            ledger.apply(&f.txs[0]).unwrap();
            for input in f.txs[0].intent().inputs() {assert!(!ledger.contains(input));}
            for output in f.txs[0].intent().output_records().unwrap() {assert!(ledger.contains(&output.id));}
            assert!(ledger.apply(&f.conflict).is_err());
            ledger.apply(&f.txs[1]).unwrap();
            assert_eq!(&f.state,&before);
            println!("G2B30_NOF_NATIVE_UTXO_NTL_CROSSCHECK_OK");
        }

        // NOF-02: test-only hybrid-signed receipts on the NOF-01 model.
        // Funding bindings and receiver identities must come from trusted
        // context; this does not authenticate a real chain reserve or prove
        // finality, current unspentness to isolated merchants, or privacy.
        const NOF_MAGIC_B31:&[u8]=b"NOVBIT/TEST/NOF/SIGNED/V1";
        #[derive(Clone,Copy)]
        struct NofBindingB31 {
            network:Id, anchor:Id, serial:u64, owner:u8, payer:Id,
            units:u64, expires:u64,
        }
        struct NofSignedB31 {
            receipt:NofReceiptB30,
            receiver:Id,
            auth:novbit_quantum_shield::hybrid_owner_r3::SpendAuthorization,
        }
        fn nof_binding_b31(payer:Id)->NofBindingB31 {
            NofBindingB31 {network:[31;32],anchor:[32;32],serial:1,owner:1,payer,units:100,expires:120}
        }
        fn nof_model_b31()->NofModelB30 {
            let mut s=NofModelB30::new();s.lock(1,1,100,120).unwrap();s
        }
        fn nof_context_b31(b:&NofBindingB31,r:NofReceiptB30,receiver:Id)
            ->novbit_quantum_shield::hybrid_owner_r3::SpendContext
        {
            use novbit_quantum_shield::hybrid_owner_r3::SpendContext;
            let mut h=sha2::Sha256::new();
            h.update(b"NOVBIT/TEST/NOF/FUNDING/V1");
            h.update(b.network);h.update(b.anchor);h.update(b.serial.to_be_bytes());
            h.update([b.owner]);h.update(b.payer);h.update(b.units.to_be_bytes());h.update(b.expires.to_be_bytes());
            let input:Id=h.finalize().into();
            let mut h=sha2::Sha256::new();
            h.update(b"NOVBIT/TEST/NOF/RECEIPT/V1");h.update(input);
            h.update(r.serial.to_be_bytes());h.update([r.owner]);h.update(r.units.to_be_bytes());
            h.update([r.recipient]);h.update(receiver);
            SpendContext {network:b.network,checkpoint:b.anchor,transaction:h.finalize().into(),input,owner:b.payer}
        }
        fn nof_verify_b31(s:&NofModelB30,b:&NofBindingB31,p:&NofSignedB31,recipient:u8,receiver:Id)
            ->Result<(),NofErrorB30>
        {
            use self::NofErrorB30::*;
            use novbit_quantum_shield::hybrid_owner_r3::verify_spend;
            let r=p.receipt;
            if b.network==[0;32] || b.anchor==[0;32] || b.payer==[0;32] || receiver==[0;32] ||
               receiver==b.payer || p.receiver!=receiver || r.recipient!=recipient ||
               r.serial!=b.serial || r.owner!=b.owner || r.units!=b.units {return Err(Invalid);}
            let t=s.tickets.get(&b.serial).ok_or(Invalid)?;
            if t.expires!=b.expires || t.owner!=b.owner || t.units!=b.units {return Err(Invalid);}
            if s.provisional(r.serial,r.owner,r.recipient)?!=r {return Err(Invalid);}
            verify_spend(&nof_context_b31(b,r,receiver),&p.auth).map(|_|()).map_err(|_|Invalid)
        }
        fn nof_settle_b31(s:&mut NofModelB30,b:&NofBindingB31,p:&NofSignedB31,recipient:u8,receiver:Id)
            ->Result<(),NofErrorB30>
        {
            nof_verify_b31(s,b,p,recipient,receiver)?;
            s.settle(p.receipt)
        }
        fn nof_wire_b31(p:&NofSignedB31)->Vec<u8> {
            let mut out=NOF_MAGIC_B31.to_vec();let r=p.receipt;
            out.extend_from_slice(&r.serial.to_be_bytes());out.push(r.owner);
            out.extend_from_slice(&r.units.to_be_bytes());out.push(r.recipient);
            out.extend_from_slice(&p.receiver);
            out.extend_from_slice(&p.auth.public.classical);out.extend_from_slice(&p.auth.public.quantum);
            out.extend_from_slice(&p.auth.signature.classical);out.extend_from_slice(&p.auth.signature.quantum);
            out
        }
        fn nof_decode_b31(bytes:&[u8])->Result<NofSignedB31,NofErrorB30> {
            use self::NofErrorB30::Invalid;
            use novbit_quantum_shield::hybrid_owner_r3::SpendAuthorization;
            use novbit_quantum_shield::quantum::{HybridPublicKey,HybridSignature,PUBLIC_KEY_SIZE,QUANTUM_SIGNATURE_SIZE};
            if bytes.len()!=NOF_MAGIC_B31.len()+50+32+PUBLIC_KEY_SIZE+64+QUANTUM_SIGNATURE_SIZE ||
                !bytes.starts_with(NOF_MAGIC_B31) {return Err(Invalid);}
            fn read<const N:usize>(bytes:&[u8],pos:&mut usize)->Result<[u8;N],NofErrorB30> {
                let end=(*pos).checked_add(N).ok_or(NofErrorB30::Invalid)?;
                let data=bytes.get(*pos..end).ok_or(NofErrorB30::Invalid)?.try_into().map_err(|_|NofErrorB30::Invalid)?;
                *pos=end;Ok(data)
            }
            let mut pos=NOF_MAGIC_B31.len();
            let r=NofReceiptB30 {serial:u64::from_be_bytes(read::<8>(bytes,&mut pos)?),owner:read::<1>(bytes,&mut pos)?[0],
                units:u64::from_be_bytes(read::<8>(bytes,&mut pos)?),recipient:read::<1>(bytes,&mut pos)?[0]};
            let receiver=read::<32>(bytes,&mut pos)?;
            let public=HybridPublicKey {classical:read::<32>(bytes,&mut pos)?,quantum:read::<PUBLIC_KEY_SIZE>(bytes,&mut pos)?};
            let signature=HybridSignature {classical:read::<64>(bytes,&mut pos)?,quantum:read::<QUANTUM_SIGNATURE_SIZE>(bytes,&mut pos)?};
            let p=NofSignedB31 {receipt:r,receiver,auth:SpendAuthorization {public,signature}};
            if pos!=bytes.len() || nof_wire_b31(&p).as_slice()!=bytes {return Err(Invalid);}
            Ok(p)
        }
        #[test]
        fn r32b5leg2b31_nof_signed_wire() {
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::authorize_spend;
            let (pk,sk)=generate_keys().unwrap();let payer=HybridOwner::from_public_key(&pk).unwrap().identity();
            let (rk,_)=generate_keys().unwrap();let receiver=HybridOwner::from_public_key(&rk).unwrap().identity();
            let b=nof_binding_b31(payer);let s=nof_model_b31();let before=s.clone();
            let r=s.provisional(1,1,2).unwrap();
            let p=NofSignedB31 {receipt:r,receiver,auth:authorize_spend(&nof_context_b31(&b,r,receiver),&pk,&sk).unwrap()};
            let wire=nof_wire_b31(&p);let decoded=nof_decode_b31(&wire).unwrap();
            assert_eq!(nof_wire_b31(&decoded),wire);assert_eq!(nof_verify_b31(&s,&b,&decoded,2,receiver),Ok(()));
            assert!(nof_decode_b31(&wire[..wire.len()-1]).is_err());
            let mut extended=wire.clone();extended.push(0);assert!(nof_decode_b31(&extended).is_err());
            let mut malformed=wire.clone();malformed[0]^=1;assert!(nof_decode_b31(&malformed).is_err());
            assert_eq!(s,before);
            println!("G2B31_NOF_HYBRID_WIRE_PROVISIONAL_OK");
        }
        #[test]
        fn r32b5leg2b31_nof_signed_tamper() {
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::authorize_spend;
            let (pk,sk)=generate_keys().unwrap();let payer=HybridOwner::from_public_key(&pk).unwrap().identity();
            let (rk,_)=generate_keys().unwrap();let receiver=HybridOwner::from_public_key(&rk).unwrap().identity();
            let (evil,evil_sk)=generate_keys().unwrap();let attacker=HybridOwner::from_public_key(&evil).unwrap().identity();
            let b=nof_binding_b31(payer);let s=nof_model_b31();let before=s.clone();let r=s.provisional(1,1,2).unwrap();
            let mut p=NofSignedB31 {receipt:r,receiver,auth:authorize_spend(&nof_context_b31(&b,r,receiver),&pk,&sk).unwrap()};
            assert!(nof_verify_b31(&s,&b,&p,2,receiver).is_ok());
            p.receipt.units+=1;assert!(nof_verify_b31(&s,&b,&p,2,receiver).is_err());p.receipt=r;
            p.receipt.recipient=3;p.receiver=attacker;assert!(nof_verify_b31(&s,&b,&p,3,attacker).is_err());p.receipt=r;p.receiver=receiver;
            p.receipt.serial=2;assert!(nof_verify_b31(&s,&b,&p,2,receiver).is_err());p.receipt=r;
            let mut other=b;other.network=[41;32];assert!(nof_verify_b31(&s,&other,&p,2,receiver).is_err());
            other=b;other.anchor=[42;32];assert!(nof_verify_b31(&s,&other,&p,2,receiver).is_err());
            other=b;other.expires+=1;assert!(nof_verify_b31(&s,&other,&p,2,receiver).is_err());
            p.auth.signature.classical[0]^=1;assert!(nof_verify_b31(&s,&b,&p,2,receiver).is_err());p.auth.signature.classical[0]^=1;
            p.auth.signature.quantum[0]^=1;assert!(nof_verify_b31(&s,&b,&p,2,receiver).is_err());p.auth.signature.quantum[0]^=1;
            assert!(nof_verify_b31(&s,&b,&p,2,receiver).is_ok());
            // Valid signature by another key cannot validate against the trusted payer binding.
            let foreign=nof_binding_b31(attacker);
            let q=NofSignedB31 {receipt:r,receiver,auth:authorize_spend(&nof_context_b31(&foreign,r,receiver),&evil,&evil_sk).unwrap()};
            assert!(nof_verify_b31(&s,&b,&q,2,receiver).is_err());assert_eq!(s,before);
            println!("G2B31_NOF_TAMPER_SIGNER_CONTEXT_REJECTED_OK");
        }
        #[test]
        fn r32b5leg2b31_nof_signed_replay_expiry() {
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::authorize_spend;
            let (pk,sk)=generate_keys().unwrap();let payer=HybridOwner::from_public_key(&pk).unwrap().identity();
            let (rk,_)=generate_keys().unwrap();let receiver=HybridOwner::from_public_key(&rk).unwrap().identity();
            let b=nof_binding_b31(payer);let mut s=nof_model_b31();let r=s.provisional(1,1,2).unwrap();
            let p=NofSignedB31 {receipt:r,receiver,auth:authorize_spend(&nof_context_b31(&b,r,receiver),&pk,&sk).unwrap()};
            let mut expired=s.clone();expired.advance(120).unwrap();let before=expired.clone();
            assert_eq!(nof_settle_b31(&mut expired,&b,&p,2,receiver),Err(NofErrorB30::Expired));assert_eq!(expired,before);
            expired.refund(1,1).unwrap();assert_eq!(expired.mass(),1000);
            nof_settle_b31(&mut s,&b,&p,2,receiver).unwrap();assert_eq!(s.balance(2),100);assert_eq!(s.mass(),1000);
            let before=s.clone();assert_eq!(nof_settle_b31(&mut s,&b,&p,2,receiver),Err(NofErrorB30::Closed));assert_eq!(s,before);
            println!("G2B31_NOF_SIGNED_REPLAY_EXPIRY_ATOMIC_OK");
        }
        #[test]
        fn r32b5leg2b31_nof_signed_conflict() {
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::authorize_spend;
            let (pk,sk)=generate_keys().unwrap();let payer=HybridOwner::from_public_key(&pk).unwrap().identity();
            let (rk,_)=generate_keys().unwrap();let a=HybridOwner::from_public_key(&rk).unwrap().identity();
            let (rk,_)=generate_keys().unwrap();let c=HybridOwner::from_public_key(&rk).unwrap().identity();
            let b=nof_binding_b31(payer);let s=nof_model_b31();let before=s.clone();
            let r=s.provisional(1,1,2).unwrap();let t=s.provisional(1,1,3).unwrap();
            let p=NofSignedB31 {receipt:r,receiver:a,auth:authorize_spend(&nof_context_b31(&b,r,a),&pk,&sk).unwrap()};
            let q=NofSignedB31 {receipt:t,receiver:c,auth:authorize_spend(&nof_context_b31(&b,t,c),&pk,&sk).unwrap()};
            assert!(nof_verify_b31(&s.clone(),&b,&p,2,a).is_ok());assert!(nof_verify_b31(&s.clone(),&b,&q,3,c).is_ok());
            for (first,second) in [(&p,&q),(&q,&p)] {
                let mut canonical=s.clone();nof_settle_b31(&mut canonical,&b,first,first.receipt.recipient,first.receiver).unwrap();
                let saved=canonical.clone();assert_eq!(nof_settle_b31(&mut canonical,&b,second,second.receipt.recipient,second.receiver),Err(NofErrorB30::Closed));
                assert_eq!(canonical,saved);assert_eq!(canonical.mass(),1000);assert_eq!(canonical.balance(second.receipt.recipient),0);
            }
            assert_eq!(s,before);
            println!("G2B31_NOF_SIGNED_CONFLICT_NOT_FINALITY_OK");
        }

        // NOF-03: restricted, prebound mode on the NOF-01/02 model.
        // The pinned policy commitment is trusted pre-disconnection context,
        // not an on-chain inclusion proof. No secure hardware or finality.
        // Same receiver on cloned isolated devices can still accept twice.
        #[derive(Clone,Copy)]
        struct NofPolicyB32 {
            network:Id, checkpoint:Id, serial:u64, owner:u8, payer:Id,
            units:u64, expires:u64, recipient:u8, receiver:Id, invoice:Id,
        }
        impl NofPolicyB32 {
            fn valid(&self)->bool {
                self.network!=[0;32] && self.checkpoint!=[0;32] && self.payer!=[0;32] &&
                self.receiver!=[0;32] && self.invoice!=[0;32] && self.payer!=self.receiver &&
                self.owner!=0 && self.recipient!=0 && self.owner!=self.recipient &&
                self.serial!=0 && self.units!=0
            }
            fn commitment(&self)->Id {
                let mut h=sha2::Sha256::new();h.update(b"NOVBIT/TEST/NOF/BOUND-POLICY/V1");
                h.update(self.network);h.update(self.checkpoint);h.update(self.serial.to_be_bytes());
                h.update([self.owner]);h.update(self.payer);h.update(self.units.to_be_bytes());
                h.update(self.expires.to_be_bytes());h.update([self.recipient]);h.update(self.receiver);h.update(self.invoice);
                h.finalize().into()
            }
            fn binding(&self)->NofBindingB31 {
                NofBindingB31 {network:self.network,anchor:self.commitment(),serial:self.serial,
                    owner:self.owner,payer:self.payer,units:self.units,expires:self.expires}
            }
            fn funding_context(&self)->novbit_quantum_shield::hybrid_owner_r3::SpendContext {
                use novbit_quantum_shield::hybrid_owner_r3::SpendContext;
                let mut h=sha2::Sha256::new();h.update(b"NOVBIT/TEST/NOF/BOUND-FUNDING-AUTH/V1");h.update(self.commitment());
                let tx:Id=h.finalize().into();
                let mut h=sha2::Sha256::new();h.update(b"NOVBIT/TEST/NOF/BOUND-FUNDING-INPUT/V1");h.update(self.commitment());
                SpendContext {network:self.network,checkpoint:self.checkpoint,transaction:tx,input:h.finalize().into(),owner:self.payer}
            }
        }
        fn nof_policy_b32(payer:Id,receiver:Id)->NofPolicyB32 {
            NofPolicyB32 {network:[51;32],checkpoint:[52;32],serial:1,owner:1,payer,units:100,expires:120,recipient:2,receiver,invoice:[53;32]}
        }
        #[derive(Clone,Debug,PartialEq,Eq)]
        struct NofBookB32 {
            model:NofModelB30, payer:Id, network:Id, checkpoint:Id,
            pinned:std::collections::BTreeMap<u64,Id>,
        }
        impl NofBookB32 {
            fn new(payer:Id)->Self {
                Self {model:NofModelB30::new(),payer,network:[51;32],checkpoint:[52;32],pinned:Default::default()}
            }
            fn fund(&mut self,p:&NofPolicyB32,a:&novbit_quantum_shield::hybrid_owner_r3::SpendAuthorization)->Result<(),NofErrorB30> {
                use self::NofErrorB30::*;
                use novbit_quantum_shield::hybrid_owner_r3::verify_spend;
                if !p.valid() || p.owner!=1 || p.payer!=self.payer || p.network!=self.network || p.checkpoint!=self.checkpoint {return Err(Invalid);}
                if self.pinned.contains_key(&p.serial) {return Err(Duplicate);}
                verify_spend(&p.funding_context(),a).map_err(|_|Invalid)?;
                self.model.lock(p.serial,p.owner,p.units,p.expires)?;
                self.pinned.insert(p.serial,p.commitment());Ok(())
            }
            fn settle(&mut self,p:&NofPolicyB32,r:&NofSignedB31)->Result<(),NofErrorB30> {
                let pinned=*self.pinned.get(&p.serial).ok_or(NofErrorB30::Invalid)?;
                nof_pinned_verify_b32(&self.model,p,pinned,r,p.recipient,p.receiver,p.invoice)?;
                self.model.settle(r.receipt)
            }
        }
        fn nof_pinned_verify_b32(s:&NofModelB30,p:&NofPolicyB32,pinned:Id,r:&NofSignedB31,
            recipient:u8,receiver:Id,invoice:Id)->Result<(),NofErrorB30>
        {
            if !p.valid() || p.commitment()!=pinned || p.recipient!=recipient || p.receiver!=receiver || p.invoice!=invoice {
                return Err(NofErrorB30::Invalid);
            }
            nof_verify_b31(s,&p.binding(),r,recipient,receiver)
        }
        #[test]
        fn r32b5leg2b32_nof_bound_funding() {
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::authorize_spend;
            let (pk,sk)=generate_keys().unwrap();let payer=HybridOwner::from_public_key(&pk).unwrap().identity();
            let (rk,_)=generate_keys().unwrap();let receiver=HybridOwner::from_public_key(&rk).unwrap().identity();
            let p=nof_policy_b32(payer,receiver);let mut book=NofBookB32::new(payer);let before=book.clone();
            let mut auth=authorize_spend(&p.funding_context(),&pk,&sk).unwrap();
            auth.signature.quantum[0]^=1;assert!(book.fund(&p,&auth).is_err());assert_eq!(book,before);auth.signature.quantum[0]^=1;
            let mut forged=p;forged.units=101;assert!(book.fund(&forged,&auth).is_err());assert_eq!(book,before);
            let mut over=p;over.units=1001;let overauth=authorize_spend(&over.funding_context(),&pk,&sk).unwrap();
            assert_eq!(book.fund(&over,&overauth),Err(NofErrorB30::Insufficient));assert_eq!(book,before);
            book.fund(&p,&auth).unwrap();assert_eq!(book.model.balance(1),900);assert_eq!(book.model.locked(),100);assert_eq!(book.model.mass(),1000);
            let before=book.clone();
            let mut changed=p;changed.invoice=[54;32];let newauth=authorize_spend(&changed.funding_context(),&pk,&sk).unwrap();
            assert_eq!(book.fund(&changed,&newauth),Err(NofErrorB30::Duplicate));assert_eq!(book,before);
            println!("G2B32_NOF_BOUND_FUNDING_AUTH_IMMUTABLE_OK");
        }
        #[test]
        fn r32b5leg2b32_nof_bound_redirect() {
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::authorize_spend;
            let (pk,sk)=generate_keys().unwrap();let payer=HybridOwner::from_public_key(&pk).unwrap().identity();
            let (rk,_)=generate_keys().unwrap();let receiver=HybridOwner::from_public_key(&rk).unwrap().identity();
            let (ak,_)=generate_keys().unwrap();let alternate=HybridOwner::from_public_key(&ak).unwrap().identity();
            let p=nof_policy_b32(payer,receiver);let mut book=NofBookB32::new(payer);
            book.fund(&p,&authorize_spend(&p.funding_context(),&pk,&sk).unwrap()).unwrap();let before=book.clone();
            let r=book.model.provisional(1,1,2).unwrap();let wrong=book.model.provisional(1,1,3).unwrap();
            let good=NofSignedB31 {receipt:r,receiver,auth:authorize_spend(&nof_context_b31(&p.binding(),r,receiver),&pk,&sk).unwrap()};
            let bad=NofSignedB31 {receipt:wrong,receiver:alternate,auth:authorize_spend(&nof_context_b31(&p.binding(),wrong,alternate),&pk,&sk).unwrap()};
            // Even the legitimate payer can sign a second recipient under B31.
            assert!(nof_verify_b31(&book.model,&p.binding(),&bad,3,alternate).is_ok());
            assert!(nof_pinned_verify_b32(&book.model,&p,p.commitment(),&bad,3,alternate,p.invoice).is_err());
            assert!(book.settle(&p,&bad).is_err());assert_eq!(book,before);
            book.settle(&p,&good).unwrap();assert_eq!(book.model.balance(2),100);assert_eq!(book.model.balance(3),0);assert_eq!(book.model.mass(),1000);
            println!("G2B32_NOF_BOUND_VALID_PAYER_REDIRECT_REJECTED_OK");
        }
        #[test]
        fn r32b5leg2b32_nof_bound_forged_policy() {
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::authorize_spend;
            let (pk,sk)=generate_keys().unwrap();let payer=HybridOwner::from_public_key(&pk).unwrap().identity();
            let (rk,_)=generate_keys().unwrap();let receiver=HybridOwner::from_public_key(&rk).unwrap().identity();
            let p=nof_policy_b32(payer,receiver);let mut book=NofBookB32::new(payer);book.fund(&p,&authorize_spend(&p.funding_context(),&pk,&sk).unwrap()).unwrap();
            let pinned=*book.pinned.get(&1).unwrap();let before=book.clone();let r=book.model.provisional(1,1,2).unwrap();
            let mut forged=p;forged.invoice=[99;32];
            let signed=NofSignedB31 {receipt:r,receiver,auth:authorize_spend(&nof_context_b31(&forged.binding(),r,receiver),&pk,&sk).unwrap()};
            assert!(nof_pinned_verify_b32(&book.model,&forged,pinned,&signed,2,receiver,forged.invoice).is_err());
            assert!(book.settle(&forged,&signed).is_err());assert_eq!(book,before);
            let good=NofSignedB31 {receipt:r,receiver,auth:authorize_spend(&nof_context_b31(&p.binding(),r,receiver),&pk,&sk).unwrap()};
            assert!(nof_pinned_verify_b32(&book.model,&p,pinned,&good,2,receiver,p.invoice).is_ok());
            for changed in [NofPolicyB32 {network:[90;32],..p},NofPolicyB32 {checkpoint:[91;32],..p},NofPolicyB32 {expires:121,..p},NofPolicyB32 {units:101,..p}] {
                assert!(nof_pinned_verify_b32(&book.model,&changed,pinned,&good,2,receiver,p.invoice).is_err());
            }
            assert!(nof_pinned_verify_b32(&book.model,&p,pinned,&good,2,receiver,[99;32]).is_err());assert_eq!(book,before);
            println!("G2B32_NOF_BOUND_POLICY_INVOICE_CONTEXT_REJECTED_OK");
        }
        #[test]
        fn r32b5leg2b32_nof_bound_clone_expiry() {
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::authorize_spend;
            let (pk,sk)=generate_keys().unwrap();let payer=HybridOwner::from_public_key(&pk).unwrap().identity();
            let (rk,_)=generate_keys().unwrap();let receiver=HybridOwner::from_public_key(&rk).unwrap().identity();
            let p=nof_policy_b32(payer,receiver);let mut book=NofBookB32::new(payer);book.fund(&p,&authorize_spend(&p.funding_context(),&pk,&sk).unwrap()).unwrap();
            let r=book.model.provisional(1,1,2).unwrap();let good=NofSignedB31 {receipt:r,receiver,auth:authorize_spend(&nof_context_b31(&p.binding(),r,receiver),&pk,&sk).unwrap()};
            let pinned=p.commitment();let terminal_a=book.model.clone();let terminal_b=book.model.clone();
            let copy=nof_decode_b31(&nof_wire_b31(&good)).unwrap();
            assert!(nof_pinned_verify_b32(&terminal_a,&p,pinned,&good,2,receiver,p.invoice).is_ok());
            assert!(nof_pinned_verify_b32(&terminal_b,&p,pinned,&copy,2,receiver,p.invoice).is_ok());
            assert_eq!(terminal_a,terminal_b);assert_eq!(book.model.balance(2),0);
            let mut expired=book.clone();expired.model.advance(120).unwrap();let saved=expired.clone();
            assert_eq!(expired.settle(&p,&copy),Err(NofErrorB30::Expired));assert_eq!(expired,saved);
            book.settle(&p,&good).unwrap();let saved=book.clone();assert_eq!(book.settle(&p,&copy),Err(NofErrorB30::Closed));
            assert_eq!(book,saved);assert_eq!(book.model.balance(2),100);assert_eq!(book.model.mass(),1000);
            println!("G2B32_NOF_BOUND_CLONE_LIMIT_SINGLE_MODEL_SETTLEMENT_OK");
        }

        // NOF-04: laboratory-only guarded state transition over EXISTING
        // native UTXOs and mined test blocks. The policy opening is bound to
        // the funding output commitment. The legacy block format does NOT
        // identify reserve outputs or require sidecar admission; native
        // consensus without this wrapper can spend them. No network activation,
        // privacy claim, wallet randomness, persisted sidecar or finality.
        const NOF_AMOUNT_B33:u64=1_000_000_000;
        const NOF_REWARD_B33:u64=5_000_000_000;
        fn nof_blind_b33(p:&NofPolicyB32,salt:Id)->Scalar {
            let mut h=sha2::Sha256::new();
            h.update(b"NOVBIT/TEST/NOF/NATIVE-OPENING/V1");
            h.update(p.commitment());h.update(salt);
            Scalar::from_bytes_mod_order(h.finalize().into())
        }
        fn nof_amount_commitment_b33(units:u64,blind:Scalar)->Id {
            PedersenGens::default().commit(Scalar::from(units),blind).compress().to_bytes()
        }
        fn nof_output_b33(owner:HybridOwner,units:u64,blind:Scalar)->HybridPaymentOutput {
            let bp=BulletproofGens::new(64,1); let pc=PedersenGens::default();
            let (lo,c)=RangeProof::prove_single(&bp,&pc,&mut Transcript::new(b"NOVBIT-LOWER-V1"),units,&blind,64).unwrap();
            let (hi,_)=RangeProof::prove_single(&bp,&pc,&mut Transcript::new(b"NOVBIT-UPPER-V1"),MAX_SUPPLY-units,&(-blind),64).unwrap();
            HybridPaymentOutput::new(crate::hybrid_output_r16::CommittedOutput::new(owner,c.to_bytes()).unwrap(),
                lo.to_bytes(),hi.to_bytes()).unwrap()
        }
        #[derive(Clone,Debug,PartialEq,Eq)]
        struct NofLockB33 {
            policy:Id,payer:Id,receiver:Id,expires:u64,commitment:Id,
        }
        #[derive(Clone,Debug,PartialEq,Eq)]
        struct NofNativeB33 {
            chain:GuardedSettlement,
            locked:BTreeMap<Id,NofLockB33>,
            serials:BTreeSet<(Id,u64)>,
        }
        impl NofNativeB33 {
            fn new(chain:GuardedSettlement)->Self {
                Self {chain,locked:BTreeMap::new(),serials:BTreeSet::new()}
            }
            fn native_next(&self,b:&BranchBlockR32I<'_>)->Result<GuardedSettlement,MoneyError> {
                let mut next=self.chain.clone();
                next.apply_g2b15(b.parent,b.height,b.timestamp,b.timestamp,
                    b.transactions,b.reward,b.nonce,8)?;
                Ok(next)
            }
            fn normal(&mut self,b:&BranchBlockR32I<'_>)->Result<(),MoneyError> {
                if b.transactions.iter().any(|t|t.intent().inputs().iter().any(|id|self.locked.contains_key(id))) {
                    return Err(MoneyError::InvalidContext);
                }
                let next=self.native_next(b)?;
                self.chain=next;Ok(())
            }
            fn fund(&mut self,b:&BranchBlockR32I<'_>,id:Id,p:&NofPolicyB32,salt:Id)->Result<(),MoneyError> {
                if !p.valid() || salt==[0;32] || p.network!=self.chain.money.ledger.network ||
                    p.checkpoint!=self.chain.money.ledger.checkpoint || p.expires<=b.height ||
                    p.units>MAX_SUPPLY || b.transactions.len()!=1 || self.locked.len()>=64 || self.serials.len()>=4096 ||
                    self.serials.contains(&(p.payer,p.serial)) || self.locked.contains_key(&id) {
                    return Err(MoneyError::InvalidContext);
                }
                let tx=&b.transactions[0];let intent=tx.intent();
                if intent.fee()!=0 || intent.inputs().is_empty() ||
                    intent.inputs().iter().any(|i|self.locked.contains_key(i) ||
                        self.chain.money.ledger.owner_of(i).map(|o|o.identity())!=Some(p.payer)) {
                    return Err(MoneyError::InvalidContext);
                }
                let records=intent.output_records().map_err(|_|MoneyError::InvalidOutput)?;
                let position=records.iter().position(|o|o.id==id).ok_or(MoneyError::InvalidOutput)?;
                let output=intent.outputs().get(position).ok_or(MoneyError::InvalidOutput)?;
                let commit=nof_amount_commitment_b33(p.units,nof_blind_b33(p,salt));
                if output.descriptor().owner().identity()!=p.payer || output.descriptor().commitment()!=commit {
                    return Err(MoneyError::InvalidOutput);
                }
                let next=self.native_next(b)?;
                if next.money.ledger.active.get(&id).map(|(o,c)|(o.identity(),*c))!=Some((p.payer,commit)) {
                    return Err(MoneyError::InvalidOutput);
                }
                self.chain=next;
                self.serials.insert((p.payer,p.serial));
                self.locked.insert(id,NofLockB33 {policy:p.commitment(),payer:p.payer,receiver:p.receiver,
                    expires:p.expires,commitment:commit});
                Ok(())
            }
            // The offline receipt here is a fully signed native spend.
            // No new coin is issued by release or refund; native reward rules
            // remain exactly the previous rules. Only one reserved UTXO input
            // and one corresponding output, with an identical commitment.
            fn finish(&mut self,b:&BranchBlockR32I<'_>,id:Id,p:&NofPolicyB32,refund:bool)->Result<(),MoneyError> {
                let lock=self.locked.get(&id).ok_or(MoneyError::InvalidContext)?;
                if p.commitment()!=lock.policy || b.transactions.len()!=1 ||
                    refund!=(b.height>=lock.expires) {
                    return Err(MoneyError::InvalidContext);
                }
                let tx=&b.transactions[0];let intent=tx.intent();
                if intent.fee()!=0 || intent.inputs().len()!=1 || intent.inputs()[0]!=id || intent.outputs().len()!=1 {
                    return Err(MoneyError::InvalidContext);
                }
                let dest=if refund {lock.payer} else {lock.receiver};
                let descriptor=intent.outputs()[0].descriptor();
                if descriptor.owner().identity()!=dest || descriptor.commitment()!=lock.commitment {
                    return Err(MoneyError::InvalidOutput);
                }
                let next=self.native_next(b)?;
                if next.money.ledger.contains(&id) {return Err(MoneyError::InvalidContext);}
                self.chain=next; self.locked.remove(&id);Ok(())
            }
        }
        struct NofCaseB33 {
            book:NofNativeB33, policy:NofPolicyB32,salt:Id,reward:HybridPaymentOutput,
            source:Id,reserve:Id,change:Id,funding:HybridSignedTransaction,
            online:HybridSignedTransaction,change_spend:HybridSignedTransaction,
            pay:HybridSignedTransaction,refund:HybridSignedTransaction,redirect:HybridSignedTransaction,
        }
        fn nof_case_b33()->NofCaseB33 {
            use crate::hybrid_signed_transaction_r17::HybridIntent;
            use novbit_quantum_shield::quantum::generate_keys;
            use novbit_quantum_shield::hybrid_owner_r3::{SpendContext,authorize_spend};
            let (pk,sk)=generate_keys().unwrap();
            let payer=HybridOwner::from_public_key(&pk).unwrap();
            let (rk,_)=generate_keys().unwrap();let receiver=HybridOwner::from_public_key(&rk).unwrap();
            let (ak,_)=generate_keys().unwrap();let other=HybridOwner::from_public_key(&ak).unwrap();
            let p=NofPolicyB32 {network:NET_G2B15,checkpoint:CHECK_G2B15,serial:1,owner:1,payer:payer.identity(),
                units:NOF_AMOUNT_B33,expires:104,recipient:2,receiver:receiver.identity(),invoice:[53;32]};
            // Fixed salt solely for this test fixture, NOT wallet key generation.
            let salt=[54;32];let blind=nof_blind_b33(&p,salt);
            let change_blind=Scalar::from(42u64)-blind;
            let reward=payment_r32k(payer,NOF_REWARD_B33);
            let mut chain=anchor_g2b16();let mut source=[0;32];
            for height in 1..=101 {
                let b=signed_block_g2b15(&chain,height,&[],&reward);
                if height==1 {source=b.reward.as_ref().unwrap().0;}
                chain.apply_g2b15(b.parent,b.height,b.timestamp,b.timestamp,b.transactions,b.reward,b.nonce,8).unwrap();
            }
            let make=|input:Id,outputs:Vec<HybridPaymentOutput>| {
                let intent=HybridIntent::new(NET_G2B15,CHECK_G2B15,vec![input],outputs,0).unwrap();
                let ctx=SpendContext {network:NET_G2B15,checkpoint:CHECK_G2B15,
                    transaction:intent.intent_id().unwrap(),input,owner:payer.identity()};
                let auth=authorize_spend(&ctx,&pk,&sk).unwrap();
                HybridSignedTransaction::new(intent,vec![auth]).unwrap()
            };
            let funding=make(source,vec![nof_output_b33(payer,p.units,blind),
                nof_output_b33(payer,NOF_REWARD_B33-p.units,change_blind)]);
            let records=funding.intent().output_records().unwrap();
            let reserve=records[0].id;let change=records[1].id;
            NofCaseB33 {book:NofNativeB33::new(chain),policy:p,salt,reward,source,reserve,change,funding,
                online:make(source,vec![payment_r32k(other,NOF_REWARD_B33)]),
                change_spend:make(change,vec![nof_output_b33(other,NOF_REWARD_B33-p.units,change_blind)]),
                pay:make(reserve,vec![nof_output_b33(receiver,p.units,blind)]),
                refund:make(reserve,vec![nof_output_b33(payer,p.units,blind)]),
                redirect:make(reserve,vec![nof_output_b33(other,p.units,blind)])}
        }
        fn nof_fund_case_b33(f:&NofCaseB33)->NofNativeB33 {
            let mut book=f.book.clone();
            let b=signed_block_g2b15(&book.chain,102,std::slice::from_ref(&f.funding),&f.reward);
            book.fund(&b,f.reserve,&f.policy,f.salt).unwrap();book
        }
        #[test]
        fn r32b5leg2b33_nof_native_funding() {
            let f=nof_case_b33();let mut book=f.book.clone();let before=book.clone();
            let b=signed_block_g2b15(&book.chain,102,std::slice::from_ref(&f.funding),&f.reward);
            let forged=NofPolicyB32 {invoice:[99;32],..f.policy};
            assert!(book.fund(&b,f.reserve,&forged,f.salt).is_err());assert_eq!(book,before);
            assert!(book.fund(&b,f.reserve,&f.policy,[99;32]).is_err());assert_eq!(book,before);
            assert!(book.fund(&b,f.change,&f.policy,f.salt).is_err());assert_eq!(book,before);
            let bad=BranchBlockR32I {height:103,..b};
            assert!(book.fund(&bad,f.reserve,&f.policy,f.salt).is_err());assert_eq!(book,before);
            let book=nof_fund_case_b33(&f);
            assert!(!book.chain.money.ledger.contains(&f.source));
            assert!(book.chain.money.ledger.contains(&f.reserve));
            assert!(book.chain.money.ledger.contains(&f.change));
            assert_eq!(book.locked.len(),1);
            assert_eq!(book.chain.money.issued,crate::money::supply_at(102));
            println!("G2B33_NOF_NATIVE_FUNDING_POLICY_ATOMIC_OK");
        }
        #[test]
        fn r32b5leg2b33_nof_native_ordinary_gate() {
            let f=nof_case_b33();let mut book=nof_fund_case_b33(&f);let before=book.clone();
            let old=signed_block_g2b15(&book.chain,103,std::slice::from_ref(&f.online),&f.reward);
            assert!(book.normal(&old).is_err());assert_eq!(book,before);
            let redirect=signed_block_g2b15(&book.chain,103,std::slice::from_ref(&f.redirect),&f.reward);
            assert!(book.normal(&redirect).is_err());assert_eq!(book,before);
            // Deliberately show the legacy validation path accepts this signed
            // spend without the experimental gate. Do not claim consensus lock.
            let legacy=book.native_next(&redirect).unwrap();
            assert!(!legacy.money.ledger.contains(&f.reserve));
            let change=signed_block_g2b15(&book.chain,103,std::slice::from_ref(&f.change_spend),&f.reward);
            book.normal(&change).unwrap();
            assert!(book.chain.money.ledger.contains(&f.reserve));assert_eq!(book.locked,before.locked);
            assert!(!book.chain.money.ledger.contains(&f.change));
            println!("G2B33_NOF_NATIVE_ORDINARY_GATE_LEGACY_LIMIT_OK");
        }
        #[test]
        fn r32b5leg2b33_nof_native_redeem() {
            let f=nof_case_b33();let mut book=nof_fund_case_b33(&f);let before=book.clone();
            let bad=signed_block_g2b15(&book.chain,103,std::slice::from_ref(&f.redirect),&f.reward);
            assert!(book.finish(&bad,f.reserve,&f.policy,false).is_err());assert_eq!(book,before);
            let b=signed_block_g2b15(&book.chain,103,std::slice::from_ref(&f.pay),&f.reward);
            let forged=NofPolicyB32 {invoice:[99;32],..f.policy};
            assert!(book.finish(&b,f.reserve,&forged,false).is_err());assert_eq!(book,before);
            assert!(book.normal(&b).is_err());assert_eq!(book,before);
            book.finish(&b,f.reserve,&f.policy,false).unwrap();
            let out=f.pay.intent().output_records().unwrap()[0].id;
            assert_eq!(book.chain.money.ledger.owner_of(&out).unwrap().identity(),f.policy.receiver);
            assert!(!book.chain.money.ledger.contains(&f.reserve));assert!(book.locked.is_empty());
            let saved=book.clone();assert!(book.finish(&b,f.reserve,&f.policy,false).is_err());assert_eq!(book,saved);
            assert_eq!(book.chain.money.issued,crate::money::supply_at(103));
            println!("G2B33_NOF_NATIVE_REDEEM_REPLAY_OK");
        }
        #[test]
        fn r32b5leg2b33_nof_native_refund() {
            let f=nof_case_b33();let mut book=nof_fund_case_b33(&f);let before=book.clone();
            let early=signed_block_g2b15(&book.chain,103,std::slice::from_ref(&f.refund),&f.reward);
            assert!(book.finish(&early,f.reserve,&f.policy,true).is_err());assert_eq!(book,before);
            let empty=signed_block_g2b15(&book.chain,103,&[],&f.reward);book.normal(&empty).unwrap();
            let before=book.clone();
            let late=signed_block_g2b15(&book.chain,104,std::slice::from_ref(&f.pay),&f.reward);
            assert!(book.finish(&late,f.reserve,&f.policy,false).is_err());assert_eq!(book,before);
            let refund=signed_block_g2b15(&book.chain,104,std::slice::from_ref(&f.refund),&f.reward);
            book.finish(&refund,f.reserve,&f.policy,true).unwrap();
            let out=f.refund.intent().output_records().unwrap()[0].id;
            assert_eq!(book.chain.money.ledger.owner_of(&out).unwrap().identity(),f.policy.payer);
            assert!(!book.chain.money.ledger.contains(&f.reserve));assert!(book.locked.is_empty());
            let saved=book.clone();assert!(book.finish(&refund,f.reserve,&f.policy,true).is_err());assert_eq!(book,saved);
            assert_eq!(book.chain.money.issued,crate::money::supply_at(104));
            println!("G2B33_NOF_NATIVE_REFUND_BOUNDARY_OK");
        }

        #[test] fn r32b5f_valid_reward_atomic() {
            let mut s=fresh();
            let bp=BulletproofGens::new(64,1); let pc=PedersenGens::default();
            let blind=Scalar::from(42u64); let amount=5_000_000_000u64;
            let (lo,c)=RangeProof::prove_single(&bp,&pc,&mut Transcript::new(b"NOVBIT-LOWER-V1"),amount,&blind,64).unwrap();
            let (hi,_)=RangeProof::prove_single(&bp,&pc,&mut Transcript::new(b"NOVBIT-UPPER-V1"),MAX_SUPPLY-amount,&(-blind),64).unwrap();
            let d=crate::hybrid_output_r16::CommittedOutput::new(HybridOwner::from_identity([7;32]).unwrap(),c.to_bytes()).unwrap();
            let out=HybridPaymentOutput::new(d,lo.to_bytes(),hi.to_bytes()).unwrap();
            let id=canonical_reward_id_r32([90;32],[92;32],1,&out.descriptor()).unwrap();
            let t=transition(Some(id)); let n=nonce(&s,t,100600,true);
            let expected = crate::difficulty::expected_work(s.next_bits()).unwrap();
            let hash=work_hash(s.work_tip,t,100600,s.next_bits(),n);
            assert_eq!(s.apply([92;32],1,100600,100600,&[],Some((id,&out,blind)),n),Ok(()));
            assert_eq!(s.money.issued,amount); assert_eq!(s.difficulty.height(),1); assert_eq!(s.work_tip,hash);
            assert_eq!(s.cumulative_work(), expected);
        }
    }
}
