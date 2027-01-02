use super::*;
use crate::hybrid_crypto::{
    self, HybridPublicKey, HybridSecretKey,
};
use crate::hybrid_authentication_r1b::{
    encrypt_authenticated, AuthenticatedReceiver, AuthError,
};
use crate::protocol_security_8b5e::{
    ProtocolContext, recipient_fingerprint,
    MAX_REPLAY_ENTRIES,
};
use std::collections::HashSet;

pub const RECEIPT_SIZE: usize = 153;
pub const OPENING_SIZE: usize = 32;
const MAGIC: &[u8; 8] = b"NOVBPP02";
const PAYLOAD_SIZE: usize =
    8 + RECEIPT_SIZE + OPENING_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    Authentication(AuthError),
    InvalidFormat,
    WrongContext,
    Replay,
    Capacity,
    InvalidPayment,
}

type ReplayKey = (
    [u8; 32],
    [u8; 48],
    [u8; 32],
    [u8; 32],
    [u8; 32],
);

fn check_context(
    receipt: &[u8; RECEIPT_SIZE],
    context: &ProtocolContext,
) -> Result<(), TransportError> {
    if &receipt[..8] != b"NOVBPP01"
        || receipt[8] != 1
    {
        return Err(TransportError::InvalidFormat);
    }

    if receipt[9..41] != context.network[..]
        || receipt[81..113] != context.transaction[..]
        || context.network == [0u8; 32]
        || context.transaction == [0u8; 32]
        || context.message_id == [0u8; 32]
    {
        return Err(TransportError::WrongContext);
    }

    Ok(())
}

pub fn seal_receipt(
    sender_public: &HybridPublicKey,
    sender_secret: &HybridSecretKey,
    recipient_public: &[u8; PUBLIC_KEY_LEN],
    context: &ProtocolContext,
    receipt: &[u8; RECEIPT_SIZE],
    opening: &[u8; OPENING_SIZE],
) -> Result<Vec<u8>, TransportError> {
    check_context(receipt, context)?;

    let mut payload =
        Zeroizing::new([0u8; PAYLOAD_SIZE]);

    payload[..8].copy_from_slice(MAGIC);

    payload[8..8 + RECEIPT_SIZE]
        .copy_from_slice(receipt);

    payload[8 + RECEIPT_SIZE..]
        .copy_from_slice(opening);

    encrypt_authenticated(
        sender_public,
        sender_secret,
        recipient_public,
        context,
        &payload[..],
    ).map_err(TransportError::Authentication)
}

pub struct PaymentReceiver {
    capacity: usize,
    accepted: HashSet<ReplayKey>,
}

impl PaymentReceiver {
    pub fn new(
        capacity: usize,
    ) -> Result<Self, TransportError> {
        if capacity == 0
            || capacity > MAX_REPLAY_ENTRIES
        {
            return Err(TransportError::Capacity);
        }

        Ok(Self {
            capacity,
            accepted: HashSet::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.accepted.len()
    }

    pub fn accept_verified<T, F>(
        &mut self,
        recipient_secret: &RecipientSecret,
        recipient_public: &[u8; PUBLIC_KEY_LEN],
        expected_sender: &HybridPublicKey,
        expected: &ProtocolContext,
        envelope: &[u8],
        verify_payment: F,
    ) -> Result<T, TransportError>
    where
        F: FnOnce(
            &[u8; RECEIPT_SIZE],
            &[u8; OPENING_SIZE],
        ) -> Result<T, TransportError>,
    {
        if recipient_fingerprint(
            &expected.network,
            recipient_public,
        ) != expected.recipient {
            return Err(TransportError::WrongContext);
        }

        let key = (
            expected.network,
            expected.recipient,
            hybrid_crypto::key_id(expected_sender),
            expected.transaction,
            expected.message_id,
        );

        if self.accepted.contains(&key) {
            return Err(TransportError::Replay);
        }

        if self.accepted.len() >= self.capacity {
            return Err(TransportError::Capacity);
        }

        // Temporary receiver: authentication alone
        // does not commit the PP2 replay state.
        let mut temporary =
            AuthenticatedReceiver::new(1)
                .map_err(TransportError::Authentication)?;

        let payload = temporary.accept(
            recipient_secret,
            recipient_public,
            expected_sender,
            expected,
            envelope,
        ).map_err(TransportError::Authentication)?;

        if payload.len() != PAYLOAD_SIZE
            || &payload[..8] != MAGIC
        {
            return Err(TransportError::InvalidFormat);
        }

        let receipt: &[u8; RECEIPT_SIZE] =
            payload[8..8 + RECEIPT_SIZE]
                .try_into()
                .map_err(|_| TransportError::InvalidFormat)?;

        let opening: &[u8; OPENING_SIZE] =
            payload[8 + RECEIPT_SIZE..]
                .try_into()
                .map_err(|_| TransportError::InvalidFormat)?;

        check_context(receipt, expected)?;

        // Commit only after the supplied verifier succeeds.
        let result = verify_payment(receipt, opening)?;

        self.accepted.insert(key);

        Ok(result)
    }
}