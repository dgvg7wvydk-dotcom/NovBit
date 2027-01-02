use novbit_bulletproofs::{
    block::Block,
    consensus::ConsensusState,
};

use novbit_quantum_privacy_experiment::{
    RecipientSecret, PUBLIC_KEY_LEN,
    hybrid_crypto::{HybridPublicKey, HybridSecretKey},
    protocol_security_8b5e::ProtocolContext,
    payment_transport_pp2::{
        self, PaymentReceiver, TransportError,
    },
};

use crate::payment_proof_pp1::{
    PaymentReceipt, VerifiedPayment, verify_payment,
};

pub fn encrypt_receipt(
    sender_public: &HybridPublicKey,
    sender_secret: &HybridSecretKey,
    recipient_public: &[u8; PUBLIC_KEY_LEN],
    context: &ProtocolContext,
    receipt: &PaymentReceipt,
    opening: &[u8; 32],
) -> Result<Vec<u8>, TransportError> {
    let encoded = receipt.encode()
        .map_err(|_| TransportError::InvalidFormat)?;

    let bytes: &[u8; 153] = encoded.as_slice()
        .try_into()
        .map_err(|_| TransportError::InvalidFormat)?;

    payment_transport_pp2::seal_receipt(
        sender_public,
        sender_secret,
        recipient_public,
        context,
        bytes,
        opening,
    )
}

pub struct VerifiedReceiptReceiver {
    inner: PaymentReceiver,
}

impl VerifiedReceiptReceiver {
    pub fn new(
        capacity: usize,
    ) -> Result<Self, TransportError> {
        Ok(Self {
            inner: PaymentReceiver::new(capacity)?,
        })
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn accept(
        &mut self,
        recipient_secret: &RecipientSecret,
        recipient_public: &[u8; PUBLIC_KEY_LEN],
        expected_sender: &HybridPublicKey,
        context: &ProtocolContext,
        envelope: &[u8],
        base: &ConsensusState,
        blocks: &[Block],
        now: u64,
        expected_tip: [u8; 32],
        expected_recipient: [u8; 32],
        expected_amount: u64,
        minimum_confirmations: u64,
    ) -> Result<VerifiedPayment, TransportError> {
        if context.network != base.tip() {
            return Err(TransportError::WrongContext);
        }

        self.inner.accept_verified(
            recipient_secret,
            recipient_public,
            expected_sender,
            context,
            envelope,
            |bytes, opening| {
                let receipt = PaymentReceipt::decode(bytes)
                    .map_err(|_| TransportError::InvalidFormat)?;

                verify_payment(
                    base,
                    blocks,
                    now,
                    expected_tip,
                    &receipt,
                    expected_recipient,
                    expected_amount,
                    minimum_confirmations,
                    opening,
                ).map_err(|_| TransportError::InvalidPayment)
            },
        )
    }
}