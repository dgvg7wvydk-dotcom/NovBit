use super::*;
use crate::hybrid_crypto::{
    self, HybridPublicKey, HybridSecretKey, HybridSignature,
    QUANTUM_SIGNATURE_SIZE,
};
use crate::protocol_security_8b5e::{
    ProtocolContext, recipient_fingerprint,
    MAX_REPLAY_ENTRIES,
};
use std::collections::HashSet;

const AUTH_MAGIC: &[u8; 8] = b"NOVBITHA";
const AUTH_DOMAIN: &[u8] =
    b"NOVBIT/PRIVATE-HYBRID-AUTHENTICATION/V1";

pub const AUTH_VERSION: u8 = 1;

const CLASSICAL_LEN: usize = 64;
const SIG_LEN: usize = CLASSICAL_LEN + QUANTUM_SIGNATURE_SIZE;
const FIXED_LEN: usize = 8 + 1 + 4 + SIG_LEN;

pub const MAX_AUTH_PAYLOAD: usize =
    MAX_PLAINTEXT - FIXED_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    RecipientMismatch,
    InvalidContext,
    InvalidFormat,
    UnsupportedVersion,
    InvalidSignature,
    SigningFailure,
    PayloadTooLarge,
    CryptographicFailure,
    Replay,
    ReplayCapacity,
}

fn validate_context(
    context: &ProtocolContext,
) -> Result<(), AuthError> {
    if context.transaction == [0u8; 32]
        || context.message_id == [0u8; 32]
    {
        return Err(AuthError::InvalidContext);
    }

    Ok(())
}

fn transcript(
    context: &ProtocolContext,
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    validate_context(context)?;

    if payload.len() > MAX_AUTH_PAYLOAD {
        return Err(AuthError::PayloadTooLarge);
    }

    let mut bytes = Zeroizing::new(Vec::new());

    bytes.extend_from_slice(AUTH_DOMAIN);
    bytes.push(AUTH_VERSION);
    bytes.extend_from_slice(&context.network);
    bytes.extend_from_slice(&context.transaction);
    bytes.extend_from_slice(&context.message_id);
    bytes.extend_from_slice(&context.recipient);
    bytes.extend_from_slice(
        &(payload.len() as u32).to_be_bytes()
    );
    bytes.extend_from_slice(payload);

    Ok(bytes)
}

fn encode(
    payload: &[u8],
    signature: &HybridSignature,
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    if payload.len() > MAX_AUTH_PAYLOAD {
        return Err(AuthError::PayloadTooLarge);
    }

    let mut bytes = Zeroizing::new(Vec::with_capacity(
        FIXED_LEN + payload.len()
    ));

    bytes.extend_from_slice(AUTH_MAGIC);
    bytes.push(AUTH_VERSION);
    bytes.extend_from_slice(
        &(payload.len() as u32).to_be_bytes()
    );
    bytes.extend_from_slice(&signature.classical);
    bytes.extend_from_slice(&signature.quantum);
    bytes.extend_from_slice(payload);

    Ok(bytes)
}

pub fn encrypt_authenticated(
    sender_public: &HybridPublicKey,
    sender_secret: &HybridSecretKey,
    recipient_public: &[u8; PUBLIC_KEY_LEN],
    context: &ProtocolContext,
    payload: &[u8],
) -> Result<Vec<u8>, AuthError> {
    validate_context(context)?;

    if recipient_fingerprint(
        &context.network,
        recipient_public,
    ) != context.recipient {
        return Err(AuthError::RecipientMismatch);
    }

    let signed = transcript(context, payload)?;

    let signature = hybrid_crypto::sign(
        sender_public,
        sender_secret,
        &signed,
    ).map_err(|_| AuthError::SigningFailure)?;

    let body = encode(payload, &signature)?;

    encrypt(
        recipient_public,
        &context.network,
        &body,
    ).map_err(|_| AuthError::CryptographicFailure)
}

type ReplayKey = (
    NetworkId,
    [u8; 48],
    [u8; 32],
    [u8; 32],
    [u8; 32],
);

pub struct AuthenticatedReceiver {
    capacity: usize,
    accepted: HashSet<ReplayKey>,
}

impl AuthenticatedReceiver {
    pub fn new(capacity: usize) -> Result<Self, AuthError> {
        if capacity == 0 || capacity > MAX_REPLAY_ENTRIES {
            return Err(AuthError::ReplayCapacity);
        }

        Ok(Self {
            capacity,
            accepted: HashSet::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.accepted.len()
    }

    pub fn is_empty(&self) -> bool {
        self.accepted.is_empty()
    }

    pub fn accept(
        &mut self,
        recipient_secret: &RecipientSecret,
        recipient_public: &[u8; PUBLIC_KEY_LEN],
        expected_sender: &HybridPublicKey,
        expected: &ProtocolContext,
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        validate_context(expected)?;

        if &recipient_secret.public_key != recipient_public {
            return Err(AuthError::RecipientMismatch);
        }

        if recipient_fingerprint(
            &expected.network,
            recipient_public,
        ) != expected.recipient {
            return Err(AuthError::RecipientMismatch);
        }

        let replay_key = (
            expected.network,
            expected.recipient,
            hybrid_crypto::key_id(expected_sender),
            expected.transaction,
            expected.message_id,
        );

        if self.accepted.contains(&replay_key) {
            return Err(AuthError::Replay);
        }

        if self.accepted.len() >= self.capacity {
            return Err(AuthError::ReplayCapacity);
        }

        let body = decrypt(
            recipient_secret,
            &expected.network,
            envelope,
        ).map_err(|_| AuthError::CryptographicFailure)?;

        if body.len() < FIXED_LEN {
            return Err(AuthError::InvalidFormat);
        }

        if &body[..8] != AUTH_MAGIC {
            return Err(AuthError::InvalidFormat);
        }

        if body[8] != AUTH_VERSION {
            return Err(AuthError::UnsupportedVersion);
        }

        let size = u32::from_be_bytes(
            body[9..13].try_into()
                .map_err(|_| AuthError::InvalidFormat)?
        ) as usize;

        if size > MAX_AUTH_PAYLOAD
            || body.len() != FIXED_LEN + size
        {
            return Err(AuthError::InvalidFormat);
        }

        let classical: [u8; CLASSICAL_LEN] =
            body[13..13 + CLASSICAL_LEN]
                .try_into()
                .map_err(|_| AuthError::InvalidFormat)?;

        let quantum: [u8; QUANTUM_SIGNATURE_SIZE] =
            body[13 + CLASSICAL_LEN..FIXED_LEN]
                .try_into()
                .map_err(|_| AuthError::InvalidFormat)?;

        let signature = HybridSignature {
            classical,
            quantum,
        };

        let payload = &body[FIXED_LEN..];

        let signed = transcript(expected, payload)?;

        if !hybrid_crypto::verify(
            expected_sender,
            &signed,
            &signature,
        ) {
            return Err(AuthError::InvalidSignature);
        }

        let result = Zeroizing::new(payload.to_vec());

        self.accepted.insert(replay_key);

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &[u8] = b"NOVBIT EXPERIMENTAL PAYMENT";

    struct Fixture {
        sender_public: HybridPublicKey,
        sender_secret: HybridSecretKey,
        recipient_public: [u8; PUBLIC_KEY_LEN],
        recipient_secret: RecipientSecret,
        context: ProtocolContext,
    }

    impl Fixture {
        fn new() -> Self {
            let (sender_public, sender_secret) =
                hybrid_crypto::generate_keys().unwrap();

            let (recipient_public, recipient_secret) =
                generate_recipient().unwrap();

            let network = [11u8; 32];

            let context = ProtocolContext {
                network,
                transaction: [22u8; 32],
                message_id: [33u8; 32],
                recipient: recipient_fingerprint(
                    &network,
                    &recipient_public,
                ),
            };

            Self {
                sender_public,
                sender_secret,
                recipient_public,
                recipient_secret,
                context,
            }
        }

        fn envelope(&self) -> Vec<u8> {
            encrypt_authenticated(
                &self.sender_public,
                &self.sender_secret,
                &self.recipient_public,
                &self.context,
                MESSAGE,
            ).unwrap()
        }

        fn body(&self) -> Zeroizing<Vec<u8>> {
            let signed =
                transcript(&self.context, MESSAGE).unwrap();

            let signature = hybrid_crypto::sign(
                &self.sender_public,
                &self.sender_secret,
                &signed,
            ).unwrap();

            encode(MESSAGE, &signature).unwrap()
        }

        fn seal(&self, body: &[u8]) -> Vec<u8> {
            encrypt(
                &self.recipient_public,
                &self.context.network,
                body,
            ).unwrap()
        }

        fn accept(
            &self,
            receiver: &mut AuthenticatedReceiver,
            envelope: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, AuthError> {
            receiver.accept(
                &self.recipient_secret,
                &self.recipient_public,
                &self.sender_public,
                &self.context,
                envelope,
            )
        }

        fn reject_body(
            &self,
            body: &[u8],
            error: AuthError,
        ) {
            let mut receiver =
                AuthenticatedReceiver::new(8).unwrap();

            let envelope = self.seal(body);

            assert_eq!(
                self.accept(&mut receiver, &envelope).err(),
                Some(error),
            );

            assert!(receiver.is_empty());
        }
    }

    #[test]
    fn auth_01_valid_hybrid() {
        let f = Fixture::new();

        let mut receiver =
            AuthenticatedReceiver::new(8).unwrap();

        let envelope = f.envelope();

        let plaintext =
            f.accept(&mut receiver, &envelope).unwrap();

        assert_eq!(plaintext.as_slice(), MESSAGE);
        assert_eq!(receiver.len(), 1);

        // Boundary cases.
        for (i, size) in [0, MAX_AUTH_PAYLOAD]
            .into_iter().enumerate()
        {
            let mut context = f.context;
            context.message_id = [70 + i as u8; 32];

            let payload = vec![42u8; size];

            let envelope = encrypt_authenticated(
                &f.sender_public,
                &f.sender_secret,
                &f.recipient_public,
                &context,
                &payload,
            ).unwrap();

            let result = receiver.accept(
                &f.recipient_secret,
                &f.recipient_public,
                &f.sender_public,
                &context,
                &envelope,
            ).unwrap();

            assert_eq!(result.as_slice(), payload.as_slice());
        }

        let oversized = vec![0u8; MAX_AUTH_PAYLOAD + 1];

        assert_eq!(
            encrypt_authenticated(
                &f.sender_public,
                &f.sender_secret,
                &f.recipient_public,
                &f.context,
                &oversized,
            ).err(),
            Some(AuthError::PayloadTooLarge),
        );
    }

    #[test]
    fn auth_02_classical_corruption() {
        let f = Fixture::new();
        let mut body = f.body();

        body[13] ^= 1;

        f.reject_body(&body, AuthError::InvalidSignature);
    }

    #[test]
    fn auth_03_quantum_corruption() {
        let f = Fixture::new();
        let mut body = f.body();

        body[13 + CLASSICAL_LEN] ^= 1;

        f.reject_body(&body, AuthError::InvalidSignature);
    }

    #[test]
    fn auth_04_classical_missing() {
        let f = Fixture::new();
        let mut body = f.body();

        body.drain(13..13 + CLASSICAL_LEN);

        f.reject_body(&body, AuthError::InvalidFormat);

        let mut body = f.body();
        body[13..13 + CLASSICAL_LEN].fill(0);

        f.reject_body(&body, AuthError::InvalidSignature);
    }

    #[test]
    fn auth_05_quantum_missing() {
        let f = Fixture::new();
        let mut body = f.body();

        body.drain(13 + CLASSICAL_LEN..FIXED_LEN);

        f.reject_body(&body, AuthError::InvalidFormat);

        let mut body = f.body();
        body[13 + CLASSICAL_LEN..FIXED_LEN].fill(0);

        f.reject_body(&body, AuthError::InvalidSignature);
    }

    #[test]
    fn auth_06_sender_substitution() {
        let f = Fixture::new();

        let (other, _) =
            hybrid_crypto::generate_keys().unwrap();

        let mut receiver =
            AuthenticatedReceiver::new(8).unwrap();

        assert_eq!(
            receiver.accept(
                &f.recipient_secret,
                &f.recipient_public,
                &other,
                &f.context,
                &f.envelope(),
            ).err(),
            Some(AuthError::InvalidSignature),
        );

        assert!(receiver.is_empty());
    }

    #[test]
    fn auth_07_recipient_substitution() {
        let f = Fixture::new();

        let (other_public, other_secret) =
            generate_recipient().unwrap();

        let mut receiver =
            AuthenticatedReceiver::new(8).unwrap();

        let envelope = f.envelope();

        assert_eq!(
            receiver.accept(
                &other_secret,
                &f.recipient_public,
                &f.sender_public,
                &f.context,
                &envelope,
            ).err(),
            Some(AuthError::RecipientMismatch),
        );

        let mut context = f.context;

        context.recipient = recipient_fingerprint(
            &context.network,
            &other_public,
        );

        assert_eq!(
            receiver.accept(
                &f.recipient_secret,
                &other_public,
                &f.sender_public,
                &context,
                &envelope,
            ).err(),
            Some(AuthError::RecipientMismatch),
        );

        // Re-encrypt a valid signed body to another recipient.
        let redirected = encrypt(
            &other_public,
            &context.network,
            &f.body(),
        ).unwrap();

        assert_eq!(
            receiver.accept(
                &other_secret,
                &other_public,
                &f.sender_public,
                &context,
                &redirected,
            ).err(),
            Some(AuthError::InvalidSignature),
        );

        assert!(receiver.is_empty());
    }

    #[test]
    fn auth_08_transaction_and_message_substitution() {
        let f = Fixture::new();

        let mut receiver =
            AuthenticatedReceiver::new(8).unwrap();

        let envelope = f.envelope();

        for field in 0..2 {
            let mut context = f.context;

            if field == 0 {
                context.transaction[0] ^= 1;
            } else {
                context.message_id[0] ^= 1;
            }

            assert_eq!(
                receiver.accept(
                    &f.recipient_secret,
                    &f.recipient_public,
                    &f.sender_public,
                    &context,
                    &envelope,
                ).err(),
                Some(AuthError::InvalidSignature),
            );
        }

        assert!(receiver.is_empty());
    }

    #[test]
    fn auth_09_envelope_and_payload_corruption() {
        let f = Fixture::new();

        let mut receiver =
            AuthenticatedReceiver::new(8).unwrap();

        let mut envelope = f.envelope();

        let last = envelope.len() - 1;
        envelope[last] ^= 1;

        assert_eq!(
            f.accept(&mut receiver, &envelope).err(),
            Some(AuthError::CryptographicFailure),
        );

        let mut body = f.body();
        body[FIXED_LEN] ^= 1;

        f.reject_body(&body, AuthError::InvalidSignature);

        assert!(receiver.is_empty());
    }

    #[test]
    fn auth_10_network_substitution() {
        let f = Fixture::new();

        let mut receiver =
            AuthenticatedReceiver::new(8).unwrap();

        let mut context = f.context;

        context.network = [99u8; 32];

        context.recipient = recipient_fingerprint(
            &context.network,
            &f.recipient_public,
        );

        assert_eq!(
            receiver.accept(
                &f.recipient_secret,
                &f.recipient_public,
                &f.sender_public,
                &context,
                &f.envelope(),
            ).err(),
            Some(AuthError::CryptographicFailure),
        );

        let redirected = encrypt(
            &f.recipient_public,
            &context.network,
            &f.body(),
        ).unwrap();

        assert_eq!(
            receiver.accept(
                &f.recipient_secret,
                &f.recipient_public,
                &f.sender_public,
                &context,
                &redirected,
            ).err(),
            Some(AuthError::InvalidSignature),
        );

        assert!(receiver.is_empty());
    }

    #[test]
    fn auth_11_unsupported_version() {
        let f = Fixture::new();

        let mut body = f.body();
        body[8] = 255;

        f.reject_body(&body, AuthError::UnsupportedVersion);
    }

    #[test]
    fn auth_12_rejection_and_replay() {
        let f = Fixture::new();

        let mut receiver =
            AuthenticatedReceiver::new(1).unwrap();

        let mut body = f.body();
        body[13] ^= 1;

        let forged = f.seal(&body);

        assert_eq!(
            f.accept(&mut receiver, &forged).err(),
            Some(AuthError::InvalidSignature),
        );

        assert!(receiver.is_empty());

        let valid = f.envelope();

        assert_eq!(
            f.accept(&mut receiver, &valid)
                .unwrap().as_slice(),
            MESSAGE,
        );

        assert_eq!(receiver.len(), 1);

        assert_eq!(
            f.accept(&mut receiver, &valid).err(),
            Some(AuthError::Replay),
        );

        let reencrypted = f.envelope();

        assert_ne!(valid, reencrypted);

        assert_eq!(
            f.accept(&mut receiver, &reencrypted).err(),
            Some(AuthError::Replay),
        );

        let mut next = f.context;
        next.message_id = [88u8; 32];

        let next_envelope = encrypt_authenticated(
            &f.sender_public,
            &f.sender_secret,
            &f.recipient_public,
            &next,
            MESSAGE,
        ).unwrap();

        assert_eq!(
            receiver.accept(
                &f.recipient_secret,
                &f.recipient_public,
                &f.sender_public,
                &next,
                &next_envelope,
            ).err(),
            Some(AuthError::ReplayCapacity),
        );

        assert_eq!(receiver.len(), 1);
    }
}