use crate::{
    RecipientSecret,
    PUBLIC_KEY_LEN,
};

use crate::hybrid_crypto::{
    self,
    HybridPublicKey,
};

use crate::hybrid_authentication_r1b::{
    AuthError,
    AuthenticatedReceiver,
};

use crate::protocol_security_8b5e::{
    ProtocolContext,
};

use crate::persistent_replay_r1c::{
    Anchor,
    replay_id,
};

use crate::compact_replay_r1c03::{
    CompactError,
    CompactReplay,
    RecoveryOutcome,
};

use std::path::Path;

use zeroize::Zeroizing;

#[derive(Debug)]
pub enum CompactAuthError {
    Authentication(AuthError),
    Storage(CompactError),
}

impl From<AuthError> for CompactAuthError {
    fn from(error: AuthError) -> Self {
        Self::Authentication(error)
    }
}

impl From<CompactError> for CompactAuthError {
    fn from(error: CompactError) -> Self {
        Self::Storage(error)
    }
}

pub struct AcceptedMessage {
    pub anchor: Anchor,
    pub payload: Zeroizing<Vec<u8>>,
}

pub struct CompactAuthenticatedReceiver {
    store: CompactReplay,
}

impl CompactAuthenticatedReceiver {

    pub fn create(
        directory: &Path,
        capacity: usize,
    ) -> Result<(Self, Anchor), CompactAuthError> {

        let (store, anchor) =
            CompactReplay::create(directory, capacity)?;

        Ok((Self { store }, anchor))
    }

    pub fn open(
        directory: &Path,
        expected: Anchor,
    ) -> Result<Self, CompactAuthError> {

        let store =
            CompactReplay::open(directory, expected)?;

        Ok(Self { store })
    }

    pub fn recover(
        directory: &Path,
        expected: Anchor,
    ) -> Result<RecoveryOutcome, CompactAuthError> {

        Ok(CompactReplay::recover_partial_tail(
            directory,
            expected,
        )?)
    }

    pub fn accept(
        &self,
        anchor: Anchor,
        recipient_secret: &RecipientSecret,
        recipient_public: &[u8; PUBLIC_KEY_LEN],
        expected_sender: &HybridPublicKey,
        context: &ProtocolContext,
        envelope: &[u8],
    ) -> Result<AcceptedMessage, CompactAuthError> {

        // The sender and context must be trusted
        // independently by the caller.

        let mut verifier =
            AuthenticatedReceiver::new(1)?;

        // No persistent entry is created before
        // successful cryptographic authentication.

        let payload = verifier.accept(
            recipient_secret,
            recipient_public,
            expected_sender,
            context,
            envelope,
        )?;

        let sender_id =
            hybrid_crypto::key_id(expected_sender);

        let id = replay_id(
            &context.network,
            &context.recipient,
            &sender_id,
            &context.transaction,
            &context.message_id,
        );

        // The persistent store rechecks the anchor,
        // replay identifier and capacity under lock.
        // On error the plaintext is not returned.

        let next_anchor =
            self.store.record(anchor, id)?;

        Ok(AcceptedMessage {
            anchor: next_anchor,
            payload,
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

    use std::fs::{self, OpenOptions};

    use std::io::Write;

    use std::path::PathBuf;

    use std::sync::atomic::{
        AtomicU64,
        Ordering,
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(
                format!(
                    "novbit-compact-auth-{}-{}-{}",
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
                )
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
    }

    impl Fixture {
        fn new() -> Self {

            let (recipient_public, recipient_secret) =
                generate_recipient().unwrap();

            let (sender_public, sender_secret) =
                hybrid_crypto::generate_keys().unwrap();

            Self {
                recipient_public,
                recipient_secret,
                sender_public,
                sender_secret,
            }
        }

        fn context(&self, message: u8) -> ProtocolContext {

            let network = [1; 32];

            ProtocolContext {
                network,
                transaction: [2; 32],
                message_id: [message; 32],
                recipient: recipient_fingerprint(
                    &network,
                    &self.recipient_public,
                ),
            }
        }

        fn envelope(
            &self,
            context: &ProtocolContext,
            payload: &[u8],
        ) -> Vec<u8> {

            encrypt_authenticated(
                &self.sender_public,
                &self.sender_secret,
                &self.recipient_public,
                context,
                payload,
            ).unwrap()
        }

        fn accept(
            &self,
            receiver: &CompactAuthenticatedReceiver,
            anchor: Anchor,
            context: &ProtocolContext,
            envelope: &[u8],
        ) -> Result<AcceptedMessage, CompactAuthError> {

            receiver.accept(
                anchor,
                &self.recipient_secret,
                &self.recipient_public,
                &self.sender_public,
                context,
                envelope,
            )
        }
    }

    #[test]
    fn r1c03c_01_authenticated_message() {
        let dir = TestDir::new();

        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let context = fixture.context(3);

        let envelope =
            fixture.envelope(&context, b"NOVBIT");

        let accepted = fixture.accept(
            &receiver, a0, &context, &envelope,
        ).unwrap();

        assert_eq!(
            accepted.payload.as_slice(),
            b"NOVBIT",
        );

        assert_eq!(accepted.anchor.generation, 1);

        assert_eq!(
            fs::metadata(dir.0.join("journal.bin"))
                .unwrap().len(),
            140,
        );
    }

    #[test]
    fn r1c03c_02_exact_replay_after_restart() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let context = fixture.context(3);

        let envelope =
            fixture.envelope(&context, b"NOVBIT");

        let a1 = fixture.accept(
            &receiver, a0, &context, &envelope,
        ).unwrap().anchor;

        drop(receiver);

        let reopened =
            CompactAuthenticatedReceiver::open(
                &dir.0, a1,
            ).unwrap();

        assert!(matches!(
            fixture.accept(
                &reopened, a1, &context, &envelope,
            ),
            Err(CompactAuthError::Storage(
                CompactError::Replay,
            )),
        ));
    }

    #[test]
    fn r1c03c_03_reencrypted_replay() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let context = fixture.context(3);

        let first =
            fixture.envelope(&context, b"NOVBIT");

        let second =
            fixture.envelope(&context, b"NOVBIT");

        assert_ne!(first, second);

        let a1 = fixture.accept(
            &receiver, a0, &context, &first,
        ).unwrap().anchor;

        assert!(matches!(
            fixture.accept(
                &receiver, a1, &context, &second,
            ),
            Err(CompactAuthError::Storage(
                CompactError::Replay,
            )),
        ));
    }

    #[test]
    fn r1c03c_04_invalid_message_no_commit() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let context = fixture.context(3);

        let valid =
            fixture.envelope(&context, b"NOVBIT");

        let mut invalid = valid.clone();

        let last = invalid.len() - 1;

        invalid[last] ^= 1;

        let path = dir.0.join("journal.bin");

        let before = fs::read(&path).unwrap();

        assert!(matches!(
            fixture.accept(
                &receiver, a0, &context, &invalid,
            ),
            Err(CompactAuthError::Authentication(_)),
        ));

        assert_eq!(fs::read(path).unwrap(), before);

        assert!(fixture.accept(
            &receiver, a0, &context, &valid,
        ).is_ok());
    }

    #[test]
    fn r1c03c_05_wrong_sender_no_commit() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let context = fixture.context(3);

        let envelope =
            fixture.envelope(&context, b"NOVBIT");

        let (wrong_sender, _) =
            hybrid_crypto::generate_keys().unwrap();

        assert!(matches!(
            receiver.accept(
                a0,
                &fixture.recipient_secret,
                &fixture.recipient_public,
                &wrong_sender,
                &context,
                &envelope,
            ),
            Err(CompactAuthError::Authentication(_)),
        ));

        assert!(fixture.accept(
            &receiver, a0, &context, &envelope,
        ).is_ok());
    }

    #[test]
    fn r1c03c_06_wrong_recipient_no_commit() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let context = fixture.context(3);

        let envelope =
            fixture.envelope(&context, b"NOVBIT");

        let (_, wrong_secret) =
            generate_recipient().unwrap();

        assert!(matches!(
            receiver.accept(
                a0,
                &wrong_secret,
                &fixture.recipient_public,
                &fixture.sender_public,
                &context,
                &envelope,
            ),
            Err(CompactAuthError::Authentication(_)),
        ));

        assert!(fixture.accept(
            &receiver, a0, &context, &envelope,
        ).is_ok());
    }

    #[test]
    fn r1c03c_07_context_substitution() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let context = fixture.context(3);

        let envelope =
            fixture.envelope(&context, b"NOVBIT");

        let mut wrong = fixture.context(3);

        wrong.transaction = [9; 32];

        assert!(matches!(
            fixture.accept(
                &receiver, a0, &wrong, &envelope,
            ),
            Err(CompactAuthError::Authentication(_)),
        ));

        let wrong_message = fixture.context(4);

        assert!(matches!(
            fixture.accept(
                &receiver,
                a0,
                &wrong_message,
                &envelope,
            ),
            Err(CompactAuthError::Authentication(_)),
        ));

        assert!(fixture.accept(
            &receiver, a0, &context, &envelope,
        ).is_ok());
    }

    #[test]
    fn r1c03c_08_distinct_messages() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let first = fixture.context(3);
        let second = fixture.context(4);

        let e1 = fixture.envelope(&first, b"FIRST");

        let e2 = fixture.envelope(&second, b"SECOND");

        let a1 = fixture.accept(
            &receiver, a0, &first, &e1,
        ).unwrap().anchor;

        let result = fixture.accept(
            &receiver, a1, &second, &e2,
        ).unwrap();

        assert_eq!(result.anchor.generation, 2);

        assert_eq!(
            result.payload.as_slice(),
            b"SECOND",
        );
    }

    #[test]
    fn r1c03c_09_capacity_fail_closed() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 1,
            ).unwrap();

        let first = fixture.context(3);
        let second = fixture.context(4);

        let e1 = fixture.envelope(&first, b"FIRST");

        let e2 = fixture.envelope(&second, b"SECOND");

        let a1 = fixture.accept(
            &receiver, a0, &first, &e1,
        ).unwrap().anchor;

        assert!(matches!(
            fixture.accept(
                &receiver, a1, &second, &e2,
            ),
            Err(CompactAuthError::Storage(
                CompactError::Capacity,
            )),
        ));
    }

    #[test]
    fn r1c03c_10_stale_anchor_refused() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let first = fixture.context(3);
        let second = fixture.context(4);

        let e1 = fixture.envelope(&first, b"FIRST");

        let e2 = fixture.envelope(&second, b"SECOND");

        let a1 = fixture.accept(
            &receiver, a0, &first, &e1,
        ).unwrap().anchor;

        assert!(matches!(
            fixture.accept(
                &receiver, a0, &second, &e2,
            ),
            Err(CompactAuthError::Storage(
                CompactError::AnchorMismatch,
            )),
        ));

        assert!(fixture.accept(
            &receiver, a1, &second, &e2,
        ).is_ok());
    }

    #[test]
    fn r1c03c_11_recovery_and_replay_protection() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let context = fixture.context(3);

        let envelope =
            fixture.envelope(&context, b"NOVBIT");

        let a1 = fixture.accept(
            &receiver, a0, &context, &envelope,
        ).unwrap().anchor;

        let mut file = OpenOptions::new()
            .append(true)
            .open(dir.0.join("journal.bin"))
            .unwrap();

        file.write_all(&[7; 17]).unwrap();

        file.sync_all().unwrap();

        drop(file);
        drop(receiver);

        assert!(matches!(
            CompactAuthenticatedReceiver::open(
                &dir.0, a1,
            ),
            Err(CompactAuthError::Storage(
                CompactError::UncertainCommit,
            )),
        ));

        assert_eq!(
            CompactAuthenticatedReceiver::recover(
                &dir.0, a1,
            ).unwrap(),
            RecoveryOutcome::PartialTailRemoved {
                bytes: 17,
            },
        );

        let reopened =
            CompactAuthenticatedReceiver::open(
                &dir.0, a1,
            ).unwrap();

        assert!(matches!(
            fixture.accept(
                &reopened, a1, &context, &envelope,
            ),
            Err(CompactAuthError::Storage(
                CompactError::Replay,
            )),
        ));

        let next = fixture.context(4);

        let next_envelope =
            fixture.envelope(&next, b"NEXT");

        assert_eq!(
            fixture.accept(
                &reopened,
                a1,
                &next,
                &next_envelope,
            ).unwrap().anchor.generation,
            2,
        );
    }

    #[test]
    fn r1c03c_12_rollback_refused() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let path = dir.0.join("journal.bin");

        let original = fs::read(&path).unwrap();

        let context = fixture.context(3);

        let envelope =
            fixture.envelope(&context, b"NOVBIT");

        let a1 = fixture.accept(
            &receiver, a0, &context, &envelope,
        ).unwrap().anchor;

        drop(receiver);

        fs::write(path, original).unwrap();

        assert!(matches!(
            CompactAuthenticatedReceiver::open(
                &dir.0, a1,
            ),
            Err(CompactAuthError::Storage(
                CompactError::AnchorMismatch,
            )),
        ));
    }

    #[test]
    fn r1c03c_13_storage_lock_no_payload() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let context = fixture.context(3);

        let envelope =
            fixture.envelope(&context, b"NOVBIT");

        let lock = dir.0.join("writer.lock");

        fs::write(&lock, b"TEST LOCK").unwrap();

        assert!(matches!(
            fixture.accept(
                &receiver, a0, &context, &envelope,
            ),
            Err(CompactAuthError::Storage(
                CompactError::Busy,
            )),
        ));

        fs::remove_file(lock).unwrap();

        assert!(fixture.accept(
            &receiver, a0, &context, &envelope,
        ).is_ok());
    }

    #[test]
    fn r1c03c_14_corrupt_storage_no_payload() {
        let dir = TestDir::new();
        let fixture = Fixture::new();

        let (receiver, a0) =
            CompactAuthenticatedReceiver::create(
                &dir.0, 8,
            ).unwrap();

        let path = dir.0.join("journal.bin");

        let mut bytes = fs::read(&path).unwrap();

        bytes[12] ^= 1;

        fs::write(&path, &bytes).unwrap();

        let context = fixture.context(3);

        let envelope =
            fixture.envelope(&context, b"NOVBIT");

        assert!(matches!(
            fixture.accept(
                &receiver, a0, &context, &envelope,
            ),
            Err(CompactAuthError::Storage(
                CompactError::Corrupt,
            )),
        ));

        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}