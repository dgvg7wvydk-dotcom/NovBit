#![forbid(unsafe_code)]

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use crate::chain_reorganization_r1c10::
    ReorganizableChain;

use crate::payment_proof_pp1::PaymentReceipt;

use crate::payment_reorg_pp4::{
    ReorgPaymentTracker,
    PaymentSnapshot,
    ReorgPaymentError,
};

use novbit_quantum_privacy_experiment::
    secure_payment_registry_pp2_r3b::{
        SecurePaymentRegistry,
        RegistryAnchor,
    };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordinatorError {
    InvalidChain,
    InvalidPayment,
    BranchRejected,
    SettlementSuspended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchDecision {
    PaymentRevalidated,
    PaymentReviewRequired,
}

pub struct PaymentConsensus {
    base: ConsensusState,
    chain: ReorganizableChain,
    tracker: ReorgPaymentTracker,
    suspended: bool,
}

impl PaymentConsensus {
    pub fn new(
        base: ConsensusState,
        capacity: usize,
        receipt: &PaymentReceipt,
        minimum: u64,
    ) -> Result<Self, CoordinatorError> {

        if receipt.chain_id != base.tip() {
            return Err(
                CoordinatorError::InvalidPayment
            );
        }

        let tracker = ReorgPaymentTracker::new(
            receipt.chain_id,
            receipt.output_id,
            receipt.recipient,
            receipt.amount,
            minimum,
        ).map_err(
            |_| CoordinatorError::InvalidPayment
        )?;

        let chain = ReorganizableChain::new(
            base.clone(),
            capacity,
        ).map_err(
            |_| CoordinatorError::InvalidChain
        )?;

        Ok(Self {
            base,
            chain,
            tracker,
            suspended: true,
        })
    }

    pub fn state(&self) -> &ConsensusState {
        self.chain.state()
    }

    pub fn snapshot(&self) -> PaymentSnapshot {
        self.tracker.snapshot()
    }

    pub fn settlement_suspended(&self) -> bool {
        self.suspended
    }

    fn revalidate_active(
        &mut self,
        blocks: &[Block],
        now: u64,
        receipt: &PaymentReceipt,
        opening: &[u8; 32],
    ) -> BranchDecision {

        let tip = self.chain.state().tip();

        match self.tracker.revalidate(
            &self.base,
            blocks,
            now,
            tip,
            receipt,
            opening,
        ) {
            Ok(_) => {
                self.suspended =
                    self.tracker.snapshot().status !=
                    crate::payment_reorg_pp4::
                        ChainPaymentStatus::Confirmed;

                BranchDecision::PaymentRevalidated
            }

            Err(_) => {
                self.suspended = true;

                BranchDecision::PaymentReviewRequired
            }
        }
    }

    pub fn consider_branch(
        &mut self,
        candidate: &[Block],
        now: u64,
        receipt: &PaymentReceipt,
        opening: &[u8; 32],
    ) -> Result<BranchDecision, CoordinatorError> {

        // The consensus engine validates every block
        // and requires strictly superior total work.

        self.chain.consider_branch(
            candidate,
            now,
        ).map_err(
            |_| CoordinatorError::BranchRejected
        )?;

        // Fail closed after a successful branch switch.

        self.suspended = true;

        let tip = self.chain.state().tip();

        if self.tracker.invalidate(tip).is_err() {
            return Ok(
                BranchDecision::PaymentReviewRequired
            );
        }

        Ok(self.revalidate_active(
            candidate,
            now,
            receipt,
            opening,
        ))
    }

    pub fn record_confirmed(
        &mut self,
        registry: &mut SecurePaymentRegistry,
    ) -> Result<RegistryAnchor, ReorgPaymentError> {

        if self.suspended
            || self.tracker.snapshot().tip
                != Some(self.chain.state().tip())
        {
            return Err(
                ReorgPaymentError::InvalidTransition
            );
        }

        self.tracker.record_confirmed(registry)
    }
}