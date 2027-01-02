#![forbid(unsafe_code)]

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use crate::payment_proof_pp1::{
    PaymentReceipt,
    PaymentError,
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
pub enum PaymentStatus {
    Detected,
    Verified,
    Confirmed,
    Recorded,
    ReviewRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    Sender,
    Recipient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationError {
    InvalidIdentity,
    InvalidAmount,
    InvalidPolicy,
    WrongPayment,
    InvalidTransition,
    ProofRejected(PaymentError),
    RegistryRejected(SecureRegistryError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentNotification {
    pub audience: Audience,
    pub status: PaymentStatus,
    pub amount: u64,
    pub confirmations: u64,
    pub revision: u64,
    pub output_id: Id,
}

pub struct PaymentTracker {
    network: Id,
    output_id: Id,
    recipient: Id,
    amount: u64,
    minimum: u64,
    confirmations: u64,
    revision: u64,
    status: PaymentStatus,
    tip: Option<Id>,
}

impl PaymentTracker {
    pub fn new(
        network: Id,
        output_id: Id,
        recipient: Id,
        amount: u64,
        minimum: u64,
    ) -> Result<Self, NotificationError> {

        if network == [0; 32]
            || output_id == [0; 32]
            || recipient == [0; 32]
        {
            return Err(
                NotificationError::InvalidIdentity
            );
        }

        if amount == 0
            || amount > 21_000_000u64 * 100_000_000
        {
            return Err(
                NotificationError::InvalidAmount
            );
        }

        if minimum == 0 || minimum > 1024 {
            return Err(
                NotificationError::InvalidPolicy
            );
        }

        Ok(Self {
            network,
            output_id,
            recipient,
            amount,
            minimum,
            confirmations: 0,
            revision: 1,
            status: PaymentStatus::Detected,
            tip: None,
        })
    }

    pub fn status(&self) -> PaymentStatus {
        self.status
    }

    pub fn confirmations(&self) -> u64 {
        self.confirmations
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn next_revision(
        &self,
    ) -> Result<u64, NotificationError> {
        self.revision.checked_add(1)
            .ok_or(
                NotificationError::InvalidTransition
            )
    }

    fn apply_verified(
        &mut self,
        confirmations: u64,
        tip: Id,
    ) -> Result<bool, NotificationError> {

        if confirmations == 0 || tip == [0; 32] {
            return Err(
                NotificationError::InvalidTransition
            );
        }

        let next = if confirmations >= self.minimum {
            PaymentStatus::Confirmed
        } else {
            PaymentStatus::Verified
        };

        if self.tip == Some(tip)
            && self.confirmations == confirmations
            && (
                self.status == next
                || self.status == PaymentStatus::Recorded
            )
        {
            return Ok(false);
        }

        let revision = self.next_revision()?;

        self.confirmations = confirmations;
        self.tip = Some(tip);
        self.status = next;
        self.revision = revision;

        Ok(true)
    }

    pub fn verify_on_chain(
        &mut self,
        base: &ConsensusState,
        blocks: &[Block],
        now: u64,
        expected_tip: Id,
        receipt: &PaymentReceipt,
        opening: &[u8; 32],
    ) -> Result<bool, NotificationError> {

        if receipt.chain_id != self.network
            || receipt.output_id != self.output_id
            || receipt.recipient != self.recipient
            || receipt.amount != self.amount
        {
            return Err(
                NotificationError::WrongPayment
            );
        }

        let verified = verify_payment(
            base,
            blocks,
            now,
            expected_tip,
            receipt,
            self.recipient,
            self.amount,
            1,
            opening,
        ).map_err(
            NotificationError::ProofRejected
        )?;

        self.apply_verified(
            verified.confirmations,
            expected_tip,
        )
    }

    pub fn record_confirmed(
        &mut self,
        registry: &mut SecurePaymentRegistry,
    ) -> Result<RegistryAnchor, NotificationError> {

        if self.status != PaymentStatus::Confirmed {
            return Err(
                NotificationError::InvalidTransition
            );
        }

        if registry.network() != self.network {
            return Err(
                NotificationError::WrongPayment
            );
        }

        let revision = self.next_revision()?;

        let anchor = registry.record(
            self.output_id,
            self.recipient,
        ).map_err(
            NotificationError::RegistryRejected
        )?;

        self.status = PaymentStatus::Recorded;
        self.revision = revision;

        Ok(anchor)
    }

    pub fn observe_tip_change(
        &mut self,
        new_tip: Id,
    ) -> Result<bool, NotificationError> {

        if new_tip == [0; 32] {
            return Err(
                NotificationError::InvalidIdentity
            );
        }

        if self.tip.is_none()
            || self.tip == Some(new_tip)
        {
            return Ok(false);
        }

        let revision = self.next_revision()?;

        self.tip = Some(new_tip);
        self.confirmations = 0;
        self.status = PaymentStatus::ReviewRequired;
        self.revision = revision;

        Ok(true)
    }

    pub fn notification(
        &self,
        audience: Audience,
    ) -> PaymentNotification {

        PaymentNotification {
            audience,
            status: self.status,
            amount: self.amount,
            confirmations: self.confirmations,
            revision: self.revision,
            output_id: self.output_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracker() -> PaymentTracker {
        PaymentTracker::new(
            [1; 32],
            [2; 32],
            [3; 32],
            30 * 100_000_000,
            2,
        ).unwrap()
    }

    #[test]
    fn pp3_01_detected() {
        let t = tracker();
        assert_eq!(
            t.status(),
            PaymentStatus::Detected
        );
        assert_eq!(t.confirmations(), 0);
    }

    #[test]
    fn pp3_02_zero_network() {
        assert!(PaymentTracker::new(
            [0; 32], [2; 32], [3; 32], 1, 1
        ).is_err());
    }

    #[test]
    fn pp3_03_zero_output() {
        assert!(PaymentTracker::new(
            [1; 32], [0; 32], [3; 32], 1, 1
        ).is_err());
    }

    #[test]
    fn pp3_04_zero_recipient() {
        assert!(PaymentTracker::new(
            [1; 32], [2; 32], [0; 32], 1, 1
        ).is_err());
    }

    #[test]
    fn pp3_05_zero_amount() {
        assert!(PaymentTracker::new(
            [1; 32], [2; 32], [3; 32], 0, 1
        ).is_err());
    }

    #[test]
    fn pp3_06_excess_amount() {
        assert!(PaymentTracker::new(
            [1; 32], [2; 32], [3; 32],
            u64::MAX, 1
        ).is_err());
    }

    #[test]
    fn pp3_07_zero_policy() {
        assert!(PaymentTracker::new(
            [1; 32], [2; 32], [3; 32], 1, 0
        ).is_err());
    }

    #[test]
    fn pp3_08_excess_policy() {
        assert!(PaymentTracker::new(
            [1; 32], [2; 32], [3; 32], 1, 1025
        ).is_err());
    }

    #[test]
    fn pp3_09_verified() {
        let mut t = tracker();
        assert!(t.apply_verified(
            1, [4; 32]
        ).unwrap());

        assert_eq!(
            t.status(),
            PaymentStatus::Verified
        );
    }

    #[test]
    fn pp3_10_confirmed() {
        let mut t = tracker();
        t.apply_verified(2, [4; 32]).unwrap();

        assert_eq!(
            t.status(),
            PaymentStatus::Confirmed
        );
    }

    #[test]
    fn pp3_11_duplicate_event() {
        let mut t = tracker();
        t.apply_verified(2, [4; 32]).unwrap();

        let revision = t.revision();

        assert!(!t.apply_verified(
            2, [4; 32]
        ).unwrap());

        assert_eq!(t.revision(), revision);
    }

    #[test]
    fn pp3_12_sender_notification() {
        let t = tracker();

        let n = t.notification(Audience::Sender);

        assert_eq!(n.audience, Audience::Sender);
        assert_eq!(n.amount, 3_000_000_000);
    }

    #[test]
    fn pp3_13_recipient_notification() {
        let t = tracker();

        let n = t.notification(Audience::Recipient);

        assert_eq!(
            n.audience,
            Audience::Recipient
        );

        assert_eq!(n.output_id, [2; 32]);
    }

    #[test]
    fn pp3_14_tip_change() {
        let mut t = tracker();

        t.apply_verified(3, [4; 32]).unwrap();

        assert!(t.observe_tip_change(
            [5; 32]
        ).unwrap());

        assert_eq!(
            t.status(),
            PaymentStatus::ReviewRequired
        );

        assert_eq!(t.confirmations(), 0);
    }

    #[test]
    fn pp3_15_same_tip() {
        let mut t = tracker();

        t.apply_verified(3, [4; 32]).unwrap();

        assert!(!t.observe_tip_change(
            [4; 32]
        ).unwrap());

        assert_eq!(
            t.status(),
            PaymentStatus::Confirmed
        );
    }

    #[test]
    fn pp3_16_revalidation() {
        let mut t = tracker();

        t.apply_verified(3, [4; 32]).unwrap();

        t.observe_tip_change([5; 32]).unwrap();

        t.apply_verified(1, [5; 32]).unwrap();

        assert_eq!(
            t.status(),
            PaymentStatus::Verified
        );
    }

    #[test]
    fn pp3_17_zero_tip_rejected() {
        let mut t = tracker();

        assert!(t.observe_tip_change(
            [0; 32]
        ).is_err());
    }

    #[test]
    fn pp3_18_revision_increases() {
        let mut t = tracker();

        let first = t.revision();

        t.apply_verified(1, [4; 32]).unwrap();

        assert!(t.revision() > first);
    }

    #[test]
    fn pp3_19_no_zero_confirmation() {
        let mut t = tracker();

        assert!(t.apply_verified(
            0, [4; 32]
        ).is_err());

        assert_eq!(
            t.status(),
            PaymentStatus::Detected
        );
    }

    #[test]
    fn pp3_20_unverified_notification() {
        let t = tracker();

        assert_eq!(
            t.notification(
                Audience::Recipient
            ).status,
            PaymentStatus::Detected
        );
    }
}

impl PaymentTracker {
    pub(crate) fn accept_authenticated_payment(
        &mut self,
        payment: &crate::payment_proof_pp1::VerifiedPayment,
        expected_tip: Id,
    ) -> Result<bool, NotificationError> {

        if payment.receipt.chain_id != self.network
            || payment.receipt.output_id != self.output_id
            || payment.receipt.recipient != self.recipient
            || payment.receipt.amount != self.amount
        {
            return Err(
                NotificationError::WrongPayment
            );
        }

        self.apply_verified(
            payment.confirmations,
            expected_tip,
        )
    }
}
