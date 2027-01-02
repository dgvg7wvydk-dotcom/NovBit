#![forbid(unsafe_code)]

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use crate::guardian_proof_r1::{
    DefenseProof,
    LocalContext,
    Recommendation as ReorgRecommendation,
};

use crate::guardian_proof_r2::{
    ConflictProof,
};

use crate::guardian_proof_r3::{
    self as candidate_check,
    Assessment,
};

use crate::guardian_proof_r4::{
    AlertGate,
    Admission,
    Refusal,
};

pub type Id = [u8;32];

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Action {
    ContinueNormalValidation,
    VerifyEvidence,
    DeferAlert,
    RequestContext,
    RejectCandidateLocally,
    HoldAffectedPayment,
    RequireConfirmations(u64),
    SuspendLocalSettlement,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum EvidenceClass {
    Unverified,
    Filtered,
    ContextUnavailable,
    CandidateAcceptedByCore,
    CandidateRejectedByCore,
    VerifiedReorganization,
    VerifiedConflict,
    IrrelevantConflict,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Advice {
    action: Action,
    evidence: EvidenceClass,
    identity: Option<Id>,
}

impl Advice {

    fn new(
        action: Action,
        evidence: EvidenceClass,
        identity: Option<Id>,
    ) -> Self {

        Self {
            action,
            evidence,
            identity,
        }
    }

    pub fn action(&self) -> Action {
        self.action
    }

    pub fn evidence(&self) -> EvidenceClass {
        self.evidence
    }

    pub fn identity(&self) -> Option<Id> {
        self.identity
    }

    // Advice never authorizes payment.
    // CORE and the settlement policy remain mandatory.
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct PaymentRestrictions {
    confirmations: u64,
    hold: bool,
    suspended: bool,
}

impl PaymentRestrictions {

    pub fn new() -> Self {

        Self {
            confirmations: 6,
            hold: false,
            suspended: false,
        }
    }

    pub fn confirmations(&self) -> u64 {
        self.confirmations
    }

    pub fn held(&self) -> bool {
        self.hold
    }

    pub fn suspended(&self) -> bool {
        self.suspended
    }

    fn strengthen(&mut self, advice: &Advice) {

        match advice.action() {

            Action::RequireConfirmations(n) => {

                if advice.evidence()
                    == EvidenceClass::VerifiedReorganization
                {
                    self.confirmations =
                        self.confirmations.max(n);
                }
            }

            Action::SuspendLocalSettlement => {

                if advice.evidence()
                    == EvidenceClass::VerifiedReorganization
                {
                    self.suspended = true;
                }
            }

            Action::HoldAffectedPayment => {

                if advice.evidence()
                    == EvidenceClass::VerifiedConflict
                {
                    self.hold = true;
                }
            }

            _ => {}
        }
    }
}

impl Default for PaymentRestrictions {

    fn default() -> Self {
        Self::new()
    }
}

pub struct ProofEngine {
    gate: AlertGate,
}

impl ProofEngine {

    pub fn new(monotonic_seconds: u64) -> Self {

        Self {
            gate: AlertGate::new(monotonic_seconds),
        }
    }

    pub fn inspect_alert(
        &mut self,
        peer: Id,
        packet: &[u8],
        monotonic_seconds: u64,
    ) -> (Advice,Option<Refusal>) {

        match self.gate.admit(
            peer,
            packet,
            monotonic_seconds,
        ) {

            Admission::Inspect { packet_id } => (

                Advice::new(
                    Action::VerifyEvidence,
                    EvidenceClass::Unverified,
                    Some(packet_id),
                ),

                None,
            ),

            Admission::Refused(reason) => (

                Advice::new(
                    Action::DeferAlert,
                    EvidenceClass::Filtered,
                    None,
                ),

                Some(reason),
            ),
        }
    }

    pub fn inspect_block(
        &self,
        base: &ConsensusState,
        block: &Block,
        unix_seconds: u64,
    ) -> Advice {

        match candidate_check::inspect_candidate(
            base,block,unix_seconds
        ) {

            Assessment::ContextUnavailable(_) =>

                Advice::new(
                    Action::RequestContext,
                    EvidenceClass::ContextUnavailable,
                    None,
                ),

            Assessment::ValidCandidate { block,.. } =>

                Advice::new(
                    Action::ContinueNormalValidation,
                    EvidenceClass::CandidateAcceptedByCore,
                    Some(block),
                ),

            Assessment::RejectedByCore { .. } =>

                Advice::new(
                    Action::RejectCandidateLocally,
                    EvidenceClass::CandidateRejectedByCore,
                    None,
                ),
        }
    }

    pub fn inspect_reorganization(
        &self,
        proof: &DefenseProof,
        local: LocalContext,
    ) -> Advice {

        match proof.recommendation(local) {

            Ok(ReorgRecommendation::Confirmations(n)) =>

                Advice::new(
                    Action::RequireConfirmations(n),
                    EvidenceClass::VerifiedReorganization,
                    Some(proof.identity()),
                ),

            Ok(
                ReorgRecommendation::SuspendLocalSettlement
            ) =>

                Advice::new(
                    Action::SuspendLocalSettlement,
                    EvidenceClass::VerifiedReorganization,
                    Some(proof.identity()),
                ),

            Err(_) =>

                Advice::new(
                    Action::RequestContext,
                    EvidenceClass::ContextUnavailable,
                    None,
                ),
        }
    }

    pub fn inspect_conflict(
        &self,
        proof: &ConflictProof,
        local: &ConsensusState,
        transaction: &Id,
    ) -> Advice {

        match proof.recommendation(local,transaction) {

            Ok(Some(_)) =>

                Advice::new(
                    Action::HoldAffectedPayment,
                    EvidenceClass::VerifiedConflict,
                    Some(proof.identity()),
                ),

            Ok(None) =>

                Advice::new(
                    Action::ContinueNormalValidation,
                    EvidenceClass::IrrelevantConflict,
                    None,
                ),

            Err(_) =>

                Advice::new(
                    Action::RequestContext,
                    EvidenceClass::ContextUnavailable,
                    None,
                ),
        }
    }

    // Only use for the same payment and trusted
    // local context. Never reuse across transactions.

    pub fn payment_restrictions(
        &self,
        local: &ConsensusState,
        trusted_context: LocalContext,
        transaction: &Id,
        reorg: Option<&DefenseProof>,
        conflict: Option<&ConflictProof>,
    ) -> Result<PaymentRestrictions, EvidenceClass> {

        if *transaction == [0;32]
            || trusted_context.network == [0;32]
            || trusted_context.checkpoint == [0;32]
            || trusted_context.active_tip == [0;32]
            || trusted_context.active_tip != local.tip()
        {
            return Err(EvidenceClass::ContextUnavailable);
        }

        let mut result = PaymentRestrictions::new();

        if let Some(proof) = reorg {

            let advice = self.inspect_reorganization(
                proof,
                trusted_context,
            );

            if advice.evidence()
                == EvidenceClass::ContextUnavailable
            {
                return Err(EvidenceClass::ContextUnavailable);
            }

            result.strengthen(&advice);
        }

        if let Some(proof) = conflict {

            let advice = self.inspect_conflict(
                proof,
                local,
                transaction,
            );

            if advice.evidence()
                == EvidenceClass::ContextUnavailable
            {
                return Err(EvidenceClass::ContextUnavailable);
            }

            result.strengthen(&advice);
        }

        Ok(result)
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    fn advice(
        action: Action,
        evidence: EvidenceClass,
    ) -> Advice {

        Advice::new(action,evidence,None)
    }

    #[test]
    fn default_confirmations() {

        assert_eq!(
            PaymentRestrictions::new().confirmations(),
            6
        );
    }

    #[test]
    fn default_not_suspended() {

        assert!(!PaymentRestrictions::new().suspended());
    }

    #[test]
    fn default_not_held() {

        assert!(!PaymentRestrictions::new().held());
    }

    #[test]
    fn alert_requires_verification() {

        let mut engine = ProofEngine::new(0);

        let (a,error) =
            engine.inspect_alert([1;32],b"alert",0);

        assert_eq!(a.action(),Action::VerifyEvidence);
        assert_eq!(a.evidence(),EvidenceClass::Unverified);
        assert!(error.is_none());
    }

    #[test]
    fn empty_alert_deferred() {

        let mut engine = ProofEngine::new(0);

        let (a,error) =
            engine.inspect_alert([1;32],b"",0);

        assert_eq!(a.action(),Action::DeferAlert);
        assert_eq!(error,Some(Refusal::EmptyPacket));
    }

    #[test]
    fn duplicate_alert_deferred() {

        let mut engine = ProofEngine::new(0);

        engine.inspect_alert([1;32],b"alert",0);

        let (a,error) =
            engine.inspect_alert([2;32],b"alert",1);

        assert_eq!(a.action(),Action::DeferAlert);
        assert_eq!(error,Some(Refusal::DuplicatePacket));
    }

    #[test]
    fn unverified_alert_cannot_suspend() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::SuspendLocalSettlement,
            EvidenceClass::Unverified,
        ));

        assert!(!r.suspended());
    }

    #[test]
    fn filtered_alert_cannot_hold() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::HoldAffectedPayment,
            EvidenceClass::Filtered,
        ));

        assert!(!r.held());
    }

    #[test]
    fn verified_reorg_strengthens_policy() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::RequireConfirmations(24),
            EvidenceClass::VerifiedReorganization,
        ));

        assert_eq!(r.confirmations(),24);
    }

    #[test]
    fn confirmations_cannot_decrease_in_merge() {

        let mut r = PaymentRestrictions::new();

        for n in [48,12,6] {

            r.strengthen(&advice(
                Action::RequireConfirmations(n),
                EvidenceClass::VerifiedReorganization,
            ));
        }

        assert_eq!(r.confirmations(),48);
    }

    #[test]
    fn verified_critical_reorg_suspends() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::SuspendLocalSettlement,
            EvidenceClass::VerifiedReorganization,
        ));

        assert!(r.suspended());
    }

    #[test]
    fn ordinary_result_cannot_clear_suspension() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::SuspendLocalSettlement,
            EvidenceClass::VerifiedReorganization,
        ));

        r.strengthen(&advice(
            Action::ContinueNormalValidation,
            EvidenceClass::CandidateAcceptedByCore,
        ));

        assert!(r.suspended());
    }

    #[test]
    fn verified_conflict_holds_payment() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::HoldAffectedPayment,
            EvidenceClass::VerifiedConflict,
        ));

        assert!(r.held());
        assert!(!r.suspended());
    }

    #[test]
    fn irrelevant_conflict_does_not_hold() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::ContinueNormalValidation,
            EvidenceClass::IrrelevantConflict,
        ));

        assert!(!r.held());
    }

    #[test]
    fn rejected_block_does_not_suspend_payments() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::RejectCandidateLocally,
            EvidenceClass::CandidateRejectedByCore,
        ));

        assert!(!r.suspended());
        assert!(!r.held());
    }

    #[test]
    fn context_error_does_not_reduce_restrictions() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::RequireConfirmations(48),
            EvidenceClass::VerifiedReorganization,
        ));

        r.strengthen(&advice(
            Action::RequestContext,
            EvidenceClass::ContextUnavailable,
        ));

        assert_eq!(r.confirmations(),48);
    }

    #[test]
    fn combined_restrictions_preserved() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::RequireConfirmations(48),
            EvidenceClass::VerifiedReorganization,
        ));

        r.strengthen(&advice(
            Action::HoldAffectedPayment,
            EvidenceClass::VerifiedConflict,
        ));

        r.strengthen(&advice(
            Action::SuspendLocalSettlement,
            EvidenceClass::VerifiedReorganization,
        ));

        assert_eq!(r.confirmations(),48);
        assert!(r.held());
        assert!(r.suspended());
    }

    #[test]
    fn unverified_alert_cannot_raise_confirmations() {

        let mut r = PaymentRestrictions::new();

        r.strengthen(&advice(
            Action::RequireConfirmations(48),
            EvidenceClass::Unverified,
        ));

        assert_eq!(r.confirmations(),6);
    }
}