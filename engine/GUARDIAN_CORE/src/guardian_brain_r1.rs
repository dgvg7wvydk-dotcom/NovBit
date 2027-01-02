#![forbid(unsafe_code)]

use novbit_bulletproofs::consensus::ConsensusState;

use crate::guardian_proof_r1::{
    DefenseProof,
    LocalContext,
};

use crate::guardian_proof_r2::ConflictProof;

use crate::guardian_proof_r5::{
    Action,
    EvidenceClass,
    ProofEngine,
};

pub type Id = [u8;32];

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum BrainError {
    InvalidNetwork,
    InvalidCheckpoint,
    InvalidTransaction,
    ContextMismatch,
    Capacity,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum SettlementAdvice {
    ReviewRequired,
    Suspended,
    HoldAffectedPayment,
    RequireConfirmations(u64),
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct BrainState {
    confirmations: u64,
    suspended: bool,
    review_required: bool,
}

impl BrainState {

    fn new() -> Self {

        Self {
            confirmations: 6,
            suspended: false,
            review_required: true,
        }
    }

    pub fn confirmations(&self) -> u64 {
        self.confirmations
    }

    pub fn suspended(&self) -> bool {
        self.suspended
    }

    pub fn review_required(&self) -> bool {
        self.review_required
    }

    fn strengthen(&mut self, n: u64) {
        self.confirmations =
            self.confirmations.max(n);
    }

    fn suspend(&mut self) {
        self.suspended = true;
    }

    fn require_review(&mut self) {
        self.review_required = true;
    }

    fn advice(&self, held: bool) -> SettlementAdvice {

        if self.suspended {
            SettlementAdvice::Suspended
        } else if held {
            SettlementAdvice::HoldAffectedPayment
        } else if self.review_required {
            SettlementAdvice::ReviewRequired
        } else {
            SettlementAdvice::RequireConfirmations(
                self.confirmations
            )
        }
    }
}

const MAX_HELD_PAYMENTS: usize = 4096;

pub struct GuardianBrain {
    network: Id,
    checkpoint: Id,
    engine: ProofEngine,
    state: BrainState,
    held: std::collections::BTreeSet<Id>,
}

impl GuardianBrain {

    pub fn new(
        network: Id,
        checkpoint: Id,
        monotonic_seconds: u64,
    ) -> Result<Self,BrainError> {

        if network == [0;32] {
            return Err(BrainError::InvalidNetwork);
        }

        if checkpoint == [0;32] {
            return Err(BrainError::InvalidCheckpoint);
        }

        Ok(Self {
            network,
            checkpoint,
            engine: ProofEngine::new(
                monotonic_seconds
            ),
            state: BrainState::new(),
            held: std::collections::BTreeSet::new(),
        })
    }

    pub fn state(&self) -> BrainState {
        self.state
    }

    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    pub fn inspect_alert(
        &mut self,
        peer: Id,
        packet: &[u8],
        monotonic_seconds: u64,
    ) -> Action {

        let (advice,_) = self.engine.inspect_alert(
            peer,
            packet,
            monotonic_seconds,
        );

        // No payment restriction is changed
        // by unverified network traffic.

        advice.action()
    }

    pub fn observe_reorganization(
        &mut self,
        local: &ConsensusState,
        proof: &DefenseProof,
    ) -> Result<(),BrainError> {

        let context = LocalContext {
            network: self.network,
            checkpoint: self.checkpoint,
            active_tip: local.tip(),
        };

        let advice = self.engine.inspect_reorganization(
            proof,
            context,
        );

        if advice.evidence()
            != EvidenceClass::VerifiedReorganization
        {
            self.state.require_review();
            return Err(BrainError::ContextMismatch);
        }

        match advice.action() {

            Action::RequireConfirmations(n) => {
                self.state.strengthen(n);
            }

            Action::SuspendLocalSettlement => {
                self.state.suspend();
            }

            _ => {
                self.state.require_review();
                return Err(BrainError::ContextMismatch);
            }
        }

        Ok(())
    }

    pub fn observe_conflict(
        &mut self,
        local: &ConsensusState,
        proof: &ConflictProof,
        transaction: Id,
    ) -> Result<(),BrainError> {

        if transaction == [0;32] {
            return Err(BrainError::InvalidTransaction);
        }

        let advice = self.engine.inspect_conflict(
            proof,
            local,
            &transaction,
        );

        match (
            advice.evidence(),
            advice.action()
        ) {

            (
                EvidenceClass::VerifiedConflict,
                Action::HoldAffectedPayment,
            ) => {

                if !self.held.contains(&transaction)
                    && self.held.len() >= MAX_HELD_PAYMENTS
                {
                    self.state.require_review();
                    return Err(BrainError::Capacity);
                }

                self.held.insert(transaction);
                Ok(())
            }

            (
                EvidenceClass::IrrelevantConflict,
                Action::ContinueNormalValidation,
            ) => Ok(()),

            _ => {
                self.state.require_review();
                Err(BrainError::ContextMismatch)
            }
        }
    }

    pub fn settlement_advice(
        &self,
        transaction: Id,
    ) -> Result<SettlementAdvice,BrainError> {

        if transaction == [0;32] {
            return Err(BrainError::InvalidTransaction);
        }

        Ok(self.state.advice(
            self.held.contains(&transaction)
        ))
    }

    pub fn export_defensive_record(
        &self,
        generation: u64,
    ) -> Result<
        crate::guardian_brain_r2::DefensiveRecord,
        crate::guardian_brain_r2::MemoryError
    > {

        crate::guardian_brain_r2::DefensiveRecord::new(
            self.network,
            self.checkpoint,
            generation,
            self.state.confirmations,
            self.state.suspended,
            self.held.clone(),
        )
    }

    pub fn restore_restrictions(
        &mut self,
        record: &crate::guardian_brain_r2::DefensiveRecord,
    ) -> Result<
        (),
        crate::guardian_brain_r2::MemoryError
    > {

        use crate::guardian_brain_r2::MemoryError;

        self.state.require_review();

        record.verify_context(
            self.network,
            self.checkpoint,
        )?;

        let mut combined = self.held.clone();

        combined.extend(
            record.held().iter().copied()
        );

        if combined.len() > MAX_HELD_PAYMENTS {
            return Err(MemoryError::Capacity);
        }

        self.state.strengthen(
            record.confirmations()
        );

        if record.suspended() {
            self.state.suspend();
        }

        self.held = combined;

        // Restoring restrictions cannot authorize
        // settlement or clear mandatory review.

        Ok(())
    }

    // No method clears review_required.
    // No method releases a held transaction.
    // No method resets a suspension.
    //
    // Persistent trusted recovery must be
    // integrated before settlement is enabled.
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn zero_network_refused() {
        assert!(matches!(
            GuardianBrain::new([0;32],[2;32],0),
            Err(BrainError::InvalidNetwork)
        ));
    }

    #[test]
    fn zero_checkpoint_refused() {
        assert!(matches!(
            GuardianBrain::new([1;32],[0;32],0),
            Err(BrainError::InvalidCheckpoint)
        ));
    }

    #[test]
    fn startup_requires_review() {

        let brain =
            GuardianBrain::new([1;32],[2;32],0)
                .unwrap();

        assert_eq!(
            brain.settlement_advice([3;32]),
            Ok(SettlementAdvice::ReviewRequired)
        );
    }

    #[test]
    fn initial_confirmation_floor() {

        assert_eq!(
            BrainState::new().confirmations(),
            6
        );
    }

    #[test]
    fn confirmations_never_decrease() {

        let mut state = BrainState::new();

        state.strengthen(48);
        state.strengthen(12);

        assert_eq!(state.confirmations(),48);
    }

    #[test]
    fn suspension_is_retained() {

        let mut state = BrainState::new();

        state.suspend();
        state.strengthen(12);

        assert!(state.suspended());
    }

    #[test]
    fn suspension_has_priority() {

        let mut state = BrainState::new();

        state.suspend();

        assert_eq!(
            state.advice(true),
            SettlementAdvice::Suspended
        );
    }

    #[test]
    fn held_payment_has_priority_over_review() {

        assert_eq!(
            BrainState::new().advice(true),
            SettlementAdvice::HoldAffectedPayment
        );
    }

    #[test]
    fn review_does_not_clear_suspension() {

        let mut state = BrainState::new();

        state.suspend();
        state.require_review();

        assert!(state.suspended());
    }

    #[test]
    fn alert_does_not_change_state() {

        let mut brain =
            GuardianBrain::new([1;32],[2;32],0)
                .unwrap();

        let before = brain.state();

        assert_eq!(
            brain.inspect_alert([3;32],b"alert",0),
            Action::VerifyEvidence
        );

        assert_eq!(brain.state(),before);
    }

    #[test]
    fn repeated_alert_does_not_change_state() {

        let mut brain =
            GuardianBrain::new([1;32],[2;32],0)
                .unwrap();

        let before = brain.state();

        brain.inspect_alert([3;32],b"alert",0);

        assert_eq!(
            brain.inspect_alert([4;32],b"alert",1),
            Action::DeferAlert
        );

        assert_eq!(brain.state(),before);
    }

    #[test]
    fn zero_transaction_refused() {

        let brain =
            GuardianBrain::new([1;32],[2;32],0)
                .unwrap();

        assert_eq!(
            brain.settlement_advice([0;32]),
            Err(BrainError::InvalidTransaction)
        );
    }

    #[test]
    fn held_payment_is_localized() {

        let mut brain =
            GuardianBrain::new([1;32],[2;32],0)
                .unwrap();

        brain.held.insert([3;32]);

        assert_eq!(
            brain.settlement_advice([3;32]),
            Ok(SettlementAdvice::HoldAffectedPayment)
        );

        assert_eq!(
            brain.settlement_advice([4;32]),
            Ok(SettlementAdvice::ReviewRequired)
        );
    }

    #[test]
    fn restart_requires_review() {

        let mut first =
            GuardianBrain::new([1;32],[2;32],0)
                .unwrap();

        first.state.suspend();

        let restarted =
            GuardianBrain::new([1;32],[2;32],0)
                .unwrap();

        assert_eq!(
            restarted.settlement_advice([3;32]),
            Ok(SettlementAdvice::ReviewRequired)
        );
    }
}