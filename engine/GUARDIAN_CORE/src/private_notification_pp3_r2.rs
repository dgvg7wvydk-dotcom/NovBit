#![forbid(unsafe_code)]

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use novbit_quantum_privacy_experiment::{
    RecipientSecret,
    PUBLIC_KEY_LEN,
};

use novbit_quantum_privacy_experiment::
    hybrid_crypto::HybridPublicKey;

use novbit_quantum_privacy_experiment::
    protocol_security_8b5e::ProtocolContext;

use novbit_quantum_privacy_experiment::
    payment_transport_pp2::TransportError;

use novbit_quantum_privacy_experiment::
    secure_payment_registry_pp2_r3b::{
        SecurePaymentRegistry,
        RegistryAnchor,
    };

use crate::payment_proof_pp2::
    VerifiedReceiptReceiver;

use crate::payment_notification_pp3::{
    PaymentTracker,
    PaymentNotification,
    PaymentStatus,
    NotificationError,
    Audience,
    Id,
};

#[derive(Debug)]
pub enum PrivateNotificationError {
    Transport(TransportError),
    Notification(NotificationError),
    WrongContext,
}

pub struct PrivatePaymentReceiver {
    receiver: VerifiedReceiptReceiver,
    tracker: PaymentTracker,
    network: Id,
    output_id: Id,
    recipient: Id,
    amount: u64,
}

impl PrivatePaymentReceiver {
    pub fn new(
        network: Id,
        output_id: Id,
        recipient: Id,
        amount: u64,
        minimum_confirmations: u64,
        replay_capacity: usize,
    ) -> Result<Self, PrivateNotificationError> {

        let tracker = PaymentTracker::new(
            network,
            output_id,
            recipient,
            amount,
            minimum_confirmations,
        ).map_err(
            PrivateNotificationError::Notification
        )?;

        let receiver = VerifiedReceiptReceiver::new(
            replay_capacity
        ).map_err(
            PrivateNotificationError::Transport
        )?;

        Ok(Self {
            receiver,
            tracker,
            network,
            output_id,
            recipient,
            amount,
        })
    }

    pub fn receive(
        &mut self,
        recipient_secret: &RecipientSecret,
        recipient_public: &[u8; PUBLIC_KEY_LEN],
        expected_sender: &HybridPublicKey,
        context: &ProtocolContext,
        envelope: &[u8],
        base: &ConsensusState,
        blocks: &[Block],
        now: u64,
        expected_tip: Id,
    ) -> Result<
        PaymentNotification,
        PrivateNotificationError
    > {

        if context.network != self.network
            || context.transaction != self.output_id
            || expected_tip == [0; 32]
        {
            return Err(
                PrivateNotificationError::WrongContext
            );
        }

        let payment = self.receiver.accept(
            recipient_secret,
            recipient_public,
            expected_sender,
            context,
            envelope,
            base,
            blocks,
            now,
            expected_tip,
            self.recipient,
            self.amount,
            1,
        ).map_err(
            PrivateNotificationError::Transport
        )?;

        self.tracker.accept_authenticated_payment(
            &payment,
            expected_tip,
        ).map_err(
            PrivateNotificationError::Notification
        )?;

        Ok(
            self.tracker.notification(
                Audience::Recipient
            )
        )
    }

    pub fn status(&self) -> PaymentStatus {
        self.tracker.status()
    }

    pub fn record(
        &mut self,
        registry: &mut SecurePaymentRegistry,
    ) -> Result<
        RegistryAnchor,
        PrivateNotificationError
    > {

        self.tracker.record_confirmed(
            registry
        ).map_err(
            PrivateNotificationError::Notification
        )
    }

    pub fn observe_tip(
        &mut self,
        new_tip: Id,
    ) -> Result<bool, PrivateNotificationError> {

        self.tracker.observe_tip_change(
            new_tip
        ).map_err(
            PrivateNotificationError::Notification
        )
    }

    pub fn recipient_notification(
        &self,
    ) -> PaymentNotification {

        self.tracker.notification(
            Audience::Recipient
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receiver() -> PrivatePaymentReceiver {
        PrivatePaymentReceiver::new(
            [1; 32],
            [2; 32],
            [3; 32],
            30 * 100_000_000,
            2,
            16,
        ).unwrap()
    }

    #[test]
    fn pp3r2_01_initial_status() {
        let r = receiver();

        assert_eq!(
            r.status(),
            PaymentStatus::Detected
        );
    }

    #[test]
    fn pp3r2_02_recipient_role() {
        let r = receiver();

        assert_eq!(
            r.recipient_notification().audience,
            Audience::Recipient
        );
    }

    #[test]
    fn pp3r2_03_no_false_confirmation() {
        let r = receiver();

        assert_eq!(
            r.recipient_notification().confirmations,
            0
        );
    }

    #[test]
    fn pp3r2_04_zero_network() {
        assert!(PrivatePaymentReceiver::new(
            [0; 32], [2; 32], [3; 32],
            1, 1, 16
        ).is_err());
    }

    #[test]
    fn pp3r2_05_zero_output() {
        assert!(PrivatePaymentReceiver::new(
            [1; 32], [0; 32], [3; 32],
            1, 1, 16
        ).is_err());
    }

    #[test]
    fn pp3r2_06_zero_recipient() {
        assert!(PrivatePaymentReceiver::new(
            [1; 32], [2; 32], [0; 32],
            1, 1, 16
        ).is_err());
    }

    #[test]
    fn pp3r2_07_zero_amount() {
        assert!(PrivatePaymentReceiver::new(
            [1; 32], [2; 32], [3; 32],
            0, 1, 16
        ).is_err());
    }

    #[test]
    fn pp3r2_08_zero_confirmations() {
        assert!(PrivatePaymentReceiver::new(
            [1; 32], [2; 32], [3; 32],
            1, 0, 16
        ).is_err());
    }

    #[test]
    fn pp3r2_09_zero_replay_capacity() {
        assert!(PrivatePaymentReceiver::new(
            [1; 32], [2; 32], [3; 32],
            1, 1, 0
        ).is_err());
    }

    #[test]
    fn pp3r2_10_invalid_tip() {
        let mut r = receiver();

        assert!(r.observe_tip([0; 32]).is_err());
    }

    #[test]
    fn pp3r2_11_initial_tip_no_confirmation() {
        let mut r = receiver();

        assert!(!r.observe_tip(
            [4; 32]
        ).unwrap());

        assert_eq!(
            r.status(),
            PaymentStatus::Detected
        );
    }

    #[test]
    fn pp3r2_12_amount_integer_units() {
        let r = receiver();

        assert_eq!(
            r.recipient_notification().amount,
            3_000_000_000
        );
    }
}