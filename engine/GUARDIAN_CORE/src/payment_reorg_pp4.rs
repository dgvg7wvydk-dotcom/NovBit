#![forbid(unsafe_code)]

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use crate::payment_proof_pp1::{
    PaymentReceipt,
    verify_payment,
};

use novbit_quantum_privacy_experiment::
    secure_payment_registry_pp2_r3b::{
        SecurePaymentRegistry,
        SecureRegistryError,
        RegistryAnchor,
    };

pub type Id = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainPaymentStatus {
    Pending,
    Verified,
    Confirmed,
    ReviewRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReorgPaymentError {
    InvalidIdentity,
    InvalidAmount,
    InvalidPolicy,
    WrongPayment,
    InvalidTransition,
    RevisionOverflow,
    Registry(SecureRegistryError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentSnapshot {
    pub status: ChainPaymentStatus,
    pub confirmations: u64,
    pub revision: u64,
    pub recorded: bool,
    pub tip: Option<Id>,
}

pub struct ReorgPaymentTracker {
    network: Id,
    output_id: Id,
    recipient: Id,
    amount: u64,
    minimum: u64,
    snapshot: PaymentSnapshot,
}

impl ReorgPaymentTracker {
    pub fn new(
        network: Id,
        output_id: Id,
        recipient: Id,
        amount: u64,
        minimum: u64,
    ) -> Result<Self, ReorgPaymentError> {

        if network == [0; 32]
            || output_id == [0; 32]
            || recipient == [0; 32]
        {
            return Err(
                ReorgPaymentError::InvalidIdentity
            );
        }

        if amount == 0
            || amount > 21_000_000u64 * 100_000_000
        {
            return Err(
                ReorgPaymentError::InvalidAmount
            );
        }

        if minimum == 0 || minimum > 1024 {
            return Err(
                ReorgPaymentError::InvalidPolicy
            );
        }

        Ok(Self {
            network,
            output_id,
            recipient,
            amount,
            minimum,
            snapshot: PaymentSnapshot {
                status: ChainPaymentStatus::Pending,
                confirmations: 0,
                revision: 1,
                recorded: false,
                tip: None,
            },
        })
    }

    pub fn snapshot(&self) -> PaymentSnapshot {
        self.snapshot
    }

    fn transition(
        &mut self,
        status: ChainPaymentStatus,
        confirmations: u64,
        tip: Option<Id>,
        recorded: bool,
    ) -> Result<bool, ReorgPaymentError> {

        let previous = self.snapshot;

        if previous.status == status
            && previous.confirmations == confirmations
            && previous.tip == tip
            && previous.recorded == recorded
        {
            return Ok(false);
        }

        let revision = previous.revision
            .checked_add(1)
            .ok_or(
                ReorgPaymentError::RevisionOverflow
            )?;

        self.snapshot = PaymentSnapshot {
            status,
            confirmations,
            revision,
            recorded,
            tip,
        };

        Ok(true)
    }

    fn apply_verified(
        &mut self,
        tip: Id,
        confirmations: u64,
    ) -> Result<bool, ReorgPaymentError> {

        if tip == [0; 32] || confirmations == 0 {
            return Err(
                ReorgPaymentError::InvalidTransition
            );
        }

        let status =
            if confirmations >= self.minimum {
                ChainPaymentStatus::Confirmed
            } else {
                ChainPaymentStatus::Verified
            };

        self.transition(
            status,
            confirmations,
            Some(tip),
            self.snapshot.recorded,
        )
    }

    pub fn invalidate(
        &mut self,
        new_tip: Id,
    ) -> Result<bool, ReorgPaymentError> {

        if new_tip == [0; 32] {
            return Err(
                ReorgPaymentError::InvalidIdentity
            );
        }

        self.transition(
            ChainPaymentStatus::ReviewRequired,
            0,
            Some(new_tip),
            self.snapshot.recorded,
        )
    }

    pub fn observe_tip(
        &mut self,
        new_tip: Id,
    ) -> Result<bool, ReorgPaymentError> {

        if new_tip == [0; 32] {
            return Err(
                ReorgPaymentError::InvalidIdentity
            );
        }

        if self.snapshot.tip == Some(new_tip) {
            return Ok(false);
        }

        self.invalidate(new_tip)
    }

    pub fn revalidate(
        &mut self,
        base: &ConsensusState,
        active_blocks: &[Block],
        now: u64,
        expected_tip: Id,
        receipt: &PaymentReceipt,
        opening: &[u8; 32],
    ) -> Result<bool, ReorgPaymentError> {

        if expected_tip == [0; 32] {
            return Err(
                ReorgPaymentError::InvalidIdentity
            );
        }

        if receipt.chain_id != self.network
            || receipt.output_id != self.output_id
            || receipt.recipient != self.recipient
            || receipt.amount != self.amount
        {
            self.invalidate(expected_tip)?;

            return Err(
                ReorgPaymentError::WrongPayment
            );
        }

        match verify_payment(
            base,
            active_blocks,
            now,
            expected_tip,
            receipt,
            self.recipient,
            self.amount,
            1,
            opening,
        ) {
            Ok(payment) => self.apply_verified(
                expected_tip,
                payment.confirmations,
            ),

            Err(_) => {
                self.invalidate(expected_tip)?;

                Err(
                    ReorgPaymentError::InvalidTransition
                )
            }
        }
    }

    pub fn record_confirmed(
        &mut self,
        registry: &mut SecurePaymentRegistry,
    ) -> Result<RegistryAnchor, ReorgPaymentError> {

        if self.snapshot.status
            != ChainPaymentStatus::Confirmed
        {
            return Err(
                ReorgPaymentError::InvalidTransition
            );
        }

        if registry.network() != self.network {
            return Err(
                ReorgPaymentError::WrongPayment
            );
        }

        // Do not write a second payment record.
        // A preexisting record requires recovery
        // through a trusted registry context.

        if self.snapshot.recorded {
            return Err(
                ReorgPaymentError::InvalidTransition
            );
        }

        let revision = self.snapshot.revision
            .checked_add(1)
            .ok_or(
                ReorgPaymentError::RevisionOverflow
            )?;

        let anchor = registry.record(
            self.output_id,
            self.recipient,
        ).map_err(ReorgPaymentError::Registry)?;

        self.snapshot.recorded = true;
        self.snapshot.revision = revision;

        Ok(anchor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracker() -> ReorgPaymentTracker {
        ReorgPaymentTracker::new(
            [1; 32],
            [2; 32],
            [3; 32],
            30 * 100_000_000,
            2,
        ).unwrap()
    }

    #[test]
    fn reorg_01_initial_pending() {
        let t = tracker();
        assert_eq!(
            t.snapshot().status,
            ChainPaymentStatus::Pending
        );
        assert_eq!(t.snapshot().confirmations, 0);
        assert!(!t.snapshot().recorded);
    }

    #[test]
    fn reorg_02_one_confirmation() {
        let mut t = tracker();
        t.apply_verified([4; 32], 1).unwrap();
        assert_eq!(
            t.snapshot().status,
            ChainPaymentStatus::Verified
        );
    }

    #[test]
    fn reorg_03_confirmation_threshold() {
        let mut t = tracker();
        t.apply_verified([4; 32], 2).unwrap();
        assert_eq!(
            t.snapshot().status,
            ChainPaymentStatus::Confirmed
        );
    }

    #[test]
    fn reorg_04_tip_change() {
        let mut t = tracker();
        t.apply_verified([4; 32], 3).unwrap();
        t.observe_tip([5; 32]).unwrap();
        assert_eq!(
            t.snapshot().status,
            ChainPaymentStatus::ReviewRequired
        );
        assert_eq!(t.snapshot().confirmations, 0);
    }

    #[test]
    fn reorg_05_same_tip_no_revision() {
        let mut t = tracker();
        t.apply_verified([4; 32], 3).unwrap();
        let before = t.snapshot();
        assert!(!t.observe_tip([4; 32]).unwrap());
        assert_eq!(t.snapshot(), before);
    }

    #[test]
    fn reorg_06_record_survives_review() {
        let mut t = tracker();
        t.apply_verified([4; 32], 3).unwrap();

        // Simulated previously recorded state.
        t.snapshot.recorded = true;

        t.observe_tip([5; 32]).unwrap();
        assert!(t.snapshot().recorded);
        assert_eq!(t.snapshot().confirmations, 0);
    }

    #[test]
    fn reorg_07_confirmation_restored() {
        let mut t = tracker();
        t.apply_verified([4; 32], 3).unwrap();
        t.snapshot.recorded = true;
        t.observe_tip([5; 32]).unwrap();
        t.apply_verified([5; 32], 2).unwrap();
        assert!(t.snapshot().recorded);
        assert_eq!(
            t.snapshot().status,
            ChainPaymentStatus::Confirmed
        );
    }

    #[test]
    fn reorg_08_confirmation_reduced() {
        let mut t = tracker();
        t.apply_verified([4; 32], 5).unwrap();
        t.observe_tip([5; 32]).unwrap();
        t.apply_verified([5; 32], 1).unwrap();
        assert_eq!(
            t.snapshot().status,
            ChainPaymentStatus::Verified
        );
        assert_eq!(t.snapshot().confirmations, 1);
    }

    #[test]
    fn reorg_09_invalid_tip_refused() {
        let mut t = tracker();
        let before = t.snapshot();
        assert!(t.observe_tip([0; 32]).is_err());
        assert_eq!(t.snapshot(), before);
    }

    #[test]
    fn reorg_10_zero_confirmation_refused() {
        let mut t = tracker();
        let before = t.snapshot();
        assert!(t.apply_verified([4; 32], 0).is_err());
        assert_eq!(t.snapshot(), before);
    }

    #[test]
    fn reorg_11_idempotent_verification() {
        let mut t = tracker();
        t.apply_verified([4; 32], 2).unwrap();
        let before = t.snapshot();
        assert!(!t.apply_verified([4; 32], 2).unwrap());
        assert_eq!(t.snapshot(), before);
    }

    #[test]
    fn reorg_12_revision_monotonic() {
        let mut t = tracker();
        let first = t.snapshot().revision;
        t.apply_verified([4; 32], 2).unwrap();
        let second = t.snapshot().revision;
        t.observe_tip([5; 32]).unwrap();
        assert!(second > first);
        assert!(t.snapshot().revision > second);
    }

    #[test]
    fn reorg_13_revision_overflow_refused() {
        let mut t = tracker();
        t.snapshot.revision = u64::MAX;
        let before = t.snapshot();
        assert!(t.observe_tip([5; 32]).is_err());
        assert_eq!(t.snapshot(), before);
    }

    #[test]
    fn reorg_14_invalid_policy() {
        assert!(ReorgPaymentTracker::new(
            [1; 32], [2; 32], [3; 32], 1, 0,
        ).is_err());
    }

    #[test]
    fn reorg_15_invalid_amount() {
        assert!(ReorgPaymentTracker::new(
            [1; 32], [2; 32], [3; 32], 0, 1,
        ).is_err());
    }

    #[test]
    fn reorg_16_invalid_identity() {
        assert!(ReorgPaymentTracker::new(
            [0; 32], [2; 32], [3; 32], 1, 1,
        ).is_err());
    }
}