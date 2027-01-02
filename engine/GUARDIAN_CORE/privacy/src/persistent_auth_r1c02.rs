use crate::{RecipientSecret, PUBLIC_KEY_LEN};

use crate::hybrid_crypto::{
    self,
    HybridPublicKey,
};

use crate::hybrid_authentication_r1b::{
    AuthError,
    AuthenticatedReceiver,
};

use crate::protocol_security_8b5e::ProtocolContext;

use crate::persistent_replay_r1c::{
    replay_id,
    Anchor,
    PersistentReplay,
    ReplayError,
};

use std::path::Path;
use zeroize::Zeroizing;

#[derive(Debug, PartialEq, Eq)]
pub enum PersistentAuthError {
    Authentication(AuthError),
    Storage(ReplayError),
}

impl From<AuthError> for PersistentAuthError {
    fn from(error: AuthError) -> Self {
        Self::Authentication(error)
    }
}

impl From<ReplayError> for PersistentAuthError {
    fn from(error: ReplayError) -> Self {
        Self::Storage(error)
    }
}

pub struct AcceptedMessage {
    payload: Zeroizing<Vec<u8>>,
    anchor: Anchor,
}

impl AcceptedMessage {
    pub fn payload(&self) -> &[u8] {
        &self.payload[..]
    }

    pub fn anchor(&self) -> Anchor {
        self.anchor
    }
}

pub struct PersistentAuthenticatedReceiver {
    store: PersistentReplay,
}

impl PersistentAuthenticatedReceiver {
    pub fn create(
        directory: &Path,
        capacity: usize,
    ) -> Result<(Self, Anchor), PersistentAuthError> {
        let (store, anchor) =
            PersistentReplay::create(directory, capacity)?;

        Ok((Self { store }, anchor))
    }

    pub fn open(
        directory: &Path,
        expected_anchor: Anchor,
    ) -> Result<Self, PersistentAuthError> {
        let store =
            PersistentReplay::open(directory, expected_anchor)?;

        Ok(Self { store })
    }

    pub fn accept(
        &self,
        expected_anchor: Anchor,
        recipient_secret: &RecipientSecret,
        recipient_public: &[u8; PUBLIC_KEY_LEN],
        expected_sender: &HybridPublicKey,
        context: &ProtocolContext,
        envelope: &[u8],
    ) -> Result<AcceptedMessage, PersistentAuthError> {

        // Authentication is performed before any
        // persistent replay entry can be created.
        //
        // A temporary in-memory receiver avoids
        // mutating a long-lived replay cache before
        // the persistent transaction succeeds.

        let mut verifier = AuthenticatedReceiver::new(1)?;

        let payload = verifier.accept(
            recipient_secret,
            recipient_public,
            expected_sender,
            context,
            envelope,
        )?;

        let sender_id = hybrid_crypto::key_id(
            expected_sender,
        );

        let id = replay_id(
            &context.network,
            &context.recipient,
            &sender_id,
            &context.transaction,
            &context.message_id,
        );

        // No payload is returned if persistence fails.
        // The temporary plaintext is zeroized on drop.

        let anchor = self.store.record(
            expected_anchor,
            id,
        )?;

        Ok(AcceptedMessage {
            payload,
            anchor,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::generate_recipient;

    use crate::hybrid_crypto::HybridSecretKey;

    use crate::hybrid_authentication_r1b::{
        encrypt_authenticated,
    };

    use crate::protocol_security_8b5e::{
        recipient_fingerprint,
    };

    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{
        AtomicU64,
        Ordering,
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);

    const MESSAGE: &[u8] =
        b"NOVBIT/R1C02/TEST-ONLY";

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(
                format!(
                    "novbit-auth-r1c02-{}-{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(
                            std::time::UNIX_EPOCH,
                        )
                        .unwrap()
                        .as_nanos(),
                    NEXT.fetch_add(
                        1,
                        Ordering::Relaxed,
                    ),
                ),
            );

            assert!(!path.exists());

            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Fixture {
        recipient_public: [u8; PUBLIC_KEY_LEN],
        recipient_secret: RecipientSecret,
        sender_public: HybridPublicKey,
        sender_secret: HybridSecretKey,
        context: ProtocolContext,
    }

    impl Fixture {
        fn new() -> Self {
            let (recipient_public, recipient_secret) =
                generate_recipient().unwrap();

            let (sender_public, sender_secret) =
                hybrid_crypto::generate_keys().unwrap();

            let network = [1; 32];

            let context = ProtocolContext {
                network,
                transaction: [2; 32],
                message_id: [3; 32],
                recipient: recipient_fingerprint(
                    &network,
                    &recipient_public,
                ),
            };

            Self {
                recipient_public,
                recipient_secret,
                sender_public,
                sender_secret,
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

        fn accept(
            &self,
            receiver: &PersistentAuthenticatedReceiver,
            anchor: Anchor,
            envelope: &[u8],
        ) -> Result<AcceptedMessage, PersistentAuthError> {
            receiver.accept(
                anchor,
                &self.recipient_secret,
                &self.recipient_public,
                &self.sender_public,
                &self.context,
                envelope,
            )
        }
    }

    #[test]
    fn r1c02_01_valid_authenticated_message() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let accepted = f.accept(
            &receiver, a0, &f.envelope(),
        ).unwrap();

        assert_eq!(accepted.payload(), MESSAGE);
        assert_eq!(accepted.anchor().generation, 1);
    }

    #[test]
    fn r1c02_02_exact_replay_after_reopen() {
        let dir = TestDir::new();
        let f = Fixture::new();
        let envelope = f.envelope();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let a1 = f.accept(
            &receiver, a0, &envelope,
        ).unwrap().anchor();

        drop(receiver);

        let reopened =
            PersistentAuthenticatedReceiver::open(
                &dir.0, a1,
            ).unwrap();

        assert!(matches!(
            f.accept(&reopened, a1, &envelope),
            Err(PersistentAuthError::Storage(
                ReplayError::Replay
            )),
        ));
    }

    #[test]
    fn r1c02_03_reencrypted_replay_rejected() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let first = f.envelope();
        let second = f.envelope();

        assert_ne!(first, second);

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let a1 = f.accept(
            &receiver, a0, &first,
        ).unwrap().anchor();

        drop(receiver);

        let reopened =
            PersistentAuthenticatedReceiver::open(
                &dir.0, a1,
            ).unwrap();

        assert!(matches!(
            f.accept(&reopened, a1, &second),
            Err(PersistentAuthError::Storage(
                ReplayError::Replay
            )),
        ));
    }

    #[test]
    fn r1c02_04_forged_ciphertext_no_record() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let valid = f.envelope();

        let mut forged = valid.clone();

        let last = forged.len() - 1;

        forged[last] ^= 1;

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        assert!(matches!(
            f.accept(&receiver, a0, &forged),
            Err(PersistentAuthError::Authentication(_)),
        ));

        let accepted = f.accept(
            &receiver, a0, &valid,
        ).unwrap();

        assert_eq!(accepted.anchor().generation, 1);
    }

    #[test]
    fn r1c02_05_wrong_sender_no_record() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let (wrong_sender, _) =
            hybrid_crypto::generate_keys().unwrap();

        let envelope = f.envelope();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        assert!(matches!(
            receiver.accept(
                a0,
                &f.recipient_secret,
                &f.recipient_public,
                &wrong_sender,
                &f.context,
                &envelope,
            ),
            Err(PersistentAuthError::Authentication(_)),
        ));

        assert!(f.accept(
            &receiver, a0, &envelope,
        ).is_ok());
    }

    #[test]
    fn r1c02_06_wrong_recipient_no_record() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let (_, wrong_secret) =
            generate_recipient().unwrap();

        let envelope = f.envelope();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        assert!(matches!(
            receiver.accept(
                a0,
                &wrong_secret,
                &f.recipient_public,
                &f.sender_public,
                &f.context,
                &envelope,
            ),
            Err(PersistentAuthError::Authentication(_)),
        ));

        assert!(f.accept(
            &receiver, a0, &envelope,
        ).is_ok());
    }

    #[test]
    fn r1c02_07_transaction_substitution() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let wrong = ProtocolContext {
            network: f.context.network,
            transaction: [99; 32],
            message_id: f.context.message_id,
            recipient: f.context.recipient,
        };

        let envelope = f.envelope();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        assert!(matches!(
            receiver.accept(
                a0,
                &f.recipient_secret,
                &f.recipient_public,
                &f.sender_public,
                &wrong,
                &envelope,
            ),
            Err(PersistentAuthError::Authentication(_)),
        ));

        assert!(f.accept(
            &receiver, a0, &envelope,
        ).is_ok());
    }

    #[test]
    fn r1c02_08_message_id_substitution() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let wrong = ProtocolContext {
            network: f.context.network,
            transaction: f.context.transaction,
            message_id: [98; 32],
            recipient: f.context.recipient,
        };

        let envelope = f.envelope();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        assert!(matches!(
            receiver.accept(
                a0,
                &f.recipient_secret,
                &f.recipient_public,
                &f.sender_public,
                &wrong,
                &envelope,
            ),
            Err(PersistentAuthError::Authentication(_)),
        ));

        assert!(f.accept(
            &receiver, a0, &envelope,
        ).is_ok());
    }

    #[test]
    fn r1c02_09_distinct_messages_accepted() {
        let dir = TestDir::new();
        let mut f = Fixture::new();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let a1 = f.accept(
            &receiver, a0, &f.envelope(),
        ).unwrap().anchor();

        f.context.message_id = [4; 32];

        let accepted = f.accept(
            &receiver, a1, &f.envelope(),
        ).unwrap();

        assert_eq!(accepted.anchor().generation, 2);
    }

    #[test]
    fn r1c02_10_capacity_fail_closed() {
        let dir = TestDir::new();
        let mut f = Fixture::new();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 1,
            ).unwrap();

        let a1 = f.accept(
            &receiver, a0, &f.envelope(),
        ).unwrap().anchor();

        f.context.message_id = [4; 32];

        assert!(matches!(
            f.accept(&receiver, a1, &f.envelope()),
            Err(PersistentAuthError::Storage(
                ReplayError::Capacity
            )),
        ));
    }

    #[test]
    fn r1c02_11_stale_anchor_fail_closed() {
        let dir = TestDir::new();
        let mut f = Fixture::new();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let a1 = f.accept(
            &receiver, a0, &f.envelope(),
        ).unwrap().anchor();

        f.context.message_id = [4; 32];

        let second = f.envelope();

        assert!(matches!(
            f.accept(&receiver, a0, &second),
            Err(PersistentAuthError::Storage(
                ReplayError::AnchorMismatch
            )),
        ));

        assert!(f.accept(
            &receiver, a1, &second,
        ).is_ok());
    }

    #[test]
    fn r1c02_12_interrupted_storage_no_payload() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        fs::write(
            dir.0.join("pending.bin"),
            b"interrupted",
        ).unwrap();

        assert!(matches!(
            f.accept(&receiver, a0, &f.envelope()),
            Err(PersistentAuthError::Storage(
                ReplayError::UncertainCommit
            )),
        ));
    }

    #[test]
    fn r1c02_13_rollback_after_acceptance() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let a1 = f.accept(
            &receiver, a0, &f.envelope(),
        ).unwrap().anchor();

        drop(receiver);

        fs::remove_file(
            dir.0.join("state-00000000000000000001.bin"),
        ).unwrap();

        assert!(matches!(
            PersistentAuthenticatedReceiver::open(
                &dir.0, a1,
            ),
            Err(PersistentAuthError::Storage(
                ReplayError::AnchorMismatch
            )),
        ));
    }

    #[test]
    fn r1c02_14_invalid_then_valid_same_identity() {
        let dir = TestDir::new();
        let f = Fixture::new();

        let envelope = f.envelope();

        let (receiver, a0) =
            PersistentAuthenticatedReceiver::create(
                &dir.0, 1,
            ).unwrap();

        for length in [0, 1, 8, 32] {
            assert!(matches!(
                f.accept(
                    &receiver,
                    a0,
                    &envelope[..length],
                ),
                Err(PersistentAuthError::Authentication(_)),
            ));
        }

        let accepted = f.accept(
            &receiver, a0, &envelope,
        ).unwrap();

        assert_eq!(accepted.payload(), MESSAGE);
        assert_eq!(accepted.anchor().generation, 1);
    }
}