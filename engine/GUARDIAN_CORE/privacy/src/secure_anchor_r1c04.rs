use crate::{
    RecipientSecret,
    PUBLIC_KEY_LEN,
};

use crate::hybrid_crypto::HybridPublicKey;

use crate::protocol_security_8b5e::ProtocolContext;

use crate::persistent_replay_r1c::Anchor;

use crate::compact_replay_r1c03::{
    CompactError,
    CompactReplay,
    RecoveryOutcome,
};

use crate::compact_auth_r1c03c::{
    CompactAuthError,
    CompactAuthenticatedReceiver,
};

use rand_core::{OsRng, RngCore};

use sha2::{Digest, Sha256};

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

pub type RegistryId = [u8; 32];

const ID_DOMAIN: &[u8] =
    b"NOVBIT/SECURE-REGISTRY-IDENTITY/V1";

const MAX_CAPACITY: usize = 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedState {
    pub registry: RegistryId,
    pub anchor: Anchor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorStoreError {
    Unavailable,
    Conflict,
    Uncertain,
}

// Contract for a trusted external provider.
//
// read must return the latest trusted state.
//
// compare_and_set must be atomic, durable,
// authenticated and resistant to rollback.
//
// The interface itself does not provide these
// guarantees. A production backend must implement
// and independently demonstrate them.

pub trait TrustedAnchorStore: Send + Sync {

    fn read(
        &self,
    ) -> Result<Option<TrustedState>, AnchorStoreError>;

    fn compare_and_set(
        &self,
        expected: Option<TrustedState>,
        next: TrustedState,
    ) -> Result<(), AnchorStoreError>;
}

#[derive(Debug)]
pub enum SecureError {
    Storage(CompactError),
    Authentication(CompactAuthError),
    AnchorStore(AnchorStoreError),
    MissingReference,
    ExistingReference,
    RegistryMismatch,
    InvalidCapacity,
    InvalidReference,
    Randomness,
    UncertainCommit,
}

impl From<CompactError> for SecureError {
    fn from(error: CompactError) -> Self {
        Self::Storage(error)
    }
}

impl From<CompactAuthError> for SecureError {
    fn from(error: CompactAuthError) -> Self {
        Self::Authentication(error)
    }
}

impl From<AnchorStoreError> for SecureError {
    fn from(error: AnchorStoreError) -> Self {
        Self::AnchorStore(error)
    }
}

fn identity_record(
    registry: &RegistryId,
) -> [u8; 32] {

    let mut hash = Sha256::new();

    hash.update(ID_DOMAIN);
    hash.update(registry);

    hash.finalize().into()
}

fn validate_state(
    state: TrustedState,
    registry: RegistryId,
) -> Result<(), SecureError> {

    if state.registry != registry {
        return Err(SecureError::RegistryMismatch);
    }

    if registry == [0; 32]
        || state.anchor.generation == 0
        || state.anchor.generation > MAX_CAPACITY as u64
    {
        return Err(SecureError::InvalidReference);
    }

    Ok(())
}

fn confirm<S: TrustedAnchorStore>(
    provider: &S,
    expected: Option<TrustedState>,
    next: TrustedState,
) -> Result<(), SecureError> {

    validate_state(next, next.registry)?;

    match expected {
        None => {
            if next.anchor.generation != 1 {
                return Err(SecureError::InvalidReference);
            }
        }

        Some(previous) => {
            validate_state(previous, next.registry)?;

            if previous.anchor.generation.checked_add(1)
                != Some(next.anchor.generation)
            {
                return Err(SecureError::InvalidReference);
            }
        }
    }

    provider.compare_and_set(expected, next)
        .map_err(|_| SecureError::UncertainCommit)?;

    // No plaintext is released if confirmation
    // fails or the provider reports a different state.

    match provider.read() {
        Ok(Some(confirmed)) if confirmed == next => Ok(()),

        _ => Err(SecureError::UncertainCommit),
    }
}

pub struct SecureAcceptedMessage {
    payload: Zeroizing<Vec<u8>>,
    state: TrustedState,
}

impl SecureAcceptedMessage {

    pub fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }

    pub fn state(&self) -> TrustedState {
        self.state
    }
}

pub struct SecureReceiver<S: TrustedAnchorStore> {
    directory: PathBuf,
    registry: RegistryId,
    provider: S,
}

impl<S: TrustedAnchorStore> SecureReceiver<S> {

    pub fn create(
        directory: &Path,
        message_capacity: usize,
        provider: S,
    ) -> Result<Self, SecureError> {

        // One journal record is reserved for
        // the cryptographic registry identity.

        if message_capacity == 0
            || message_capacity >= MAX_CAPACITY
        {
            return Err(SecureError::InvalidCapacity);
        }

        if provider.read()?.is_some() {
            return Err(SecureError::ExistingReference);
        }

        let mut registry = [0u8; 32];

        OsRng.try_fill_bytes(&mut registry)
            .map_err(|_| SecureError::Randomness)?;

        if registry == [0; 32] {
            return Err(SecureError::Randomness);
        }

        let (store, genesis) = CompactReplay::create(
            directory,
            message_capacity + 1,
        )?;

        let initial = store.record(
            genesis,
            identity_record(&registry),
        )?;

        let state = TrustedState {
            registry,
            anchor: initial,
        };

        // If this fails, the local journal remains
        // available for diagnosis, but is not activated.

        confirm(&provider, None, state)?;

        Ok(Self {
            directory: directory.to_path_buf(),
            registry,
            provider,
        })
    }

    pub fn open(
        directory: &Path,
        registry: RegistryId,
        provider: S,
    ) -> Result<Self, SecureError> {

        let receiver = Self {
            directory: directory.to_path_buf(),
            registry,
            provider,
        };

        receiver.checked_state()?;

        Ok(receiver)
    }

    pub fn registry_id(&self) -> RegistryId {
        self.registry
    }

    fn reference(
        &self,
    ) -> Result<TrustedState, SecureError> {

        let state = self.provider.read()?
            .ok_or(SecureError::MissingReference)?;

        validate_state(state, self.registry)?;

        Ok(state)
    }

    fn checked_state(
        &self,
    ) -> Result<TrustedState, SecureError> {

        let state = self.reference()?;

        let store = CompactReplay::open(
            &self.directory,
            state.anchor,
        )?;

        if !store.contains(
            state.anchor,
            &identity_record(&self.registry),
        )? {
            return Err(SecureError::RegistryMismatch);
        }

        Ok(state)
    }

    pub fn state(
        &self,
    ) -> Result<TrustedState, SecureError> {

        self.checked_state()
    }

    pub fn accept(
        &self,
        recipient_secret: &RecipientSecret,
        recipient_public: &[u8; PUBLIC_KEY_LEN],
        expected_sender: &HybridPublicKey,
        context: &ProtocolContext,
        envelope: &[u8],
    ) -> Result<SecureAcceptedMessage, SecureError> {

        let previous = self.checked_state()?;

        let receiver = CompactAuthenticatedReceiver::open(
            &self.directory,
            previous.anchor,
        )?;

        let accepted = receiver.accept(
            previous.anchor,
            recipient_secret,
            recipient_public,
            expected_sender,
            context,
            envelope,
        )?;

        let next = TrustedState {
            registry: self.registry,
            anchor: accepted.anchor,
        };

        // The payload remains in Zeroizing memory
        // until external confirmation succeeds.

        confirm(
            &self.provider,
            Some(previous),
            next,
        )?;

        Ok(SecureAcceptedMessage {
            payload: accepted.payload,
            state: next,
        })
    }

    pub fn recover_partial(
        directory: &Path,
        registry: RegistryId,
        provider: &S,
    ) -> Result<RecoveryOutcome, SecureError> {

        let state = provider.read()?
            .ok_or(SecureError::MissingReference)?;

        validate_state(state, registry)?;

        // Check the identity record before modifying
        // a journal with an incomplete suffix.
        //
        // R1C-03 format:
        // header = 44 bytes, record = 96 bytes.

        use std::io::Read;

        let mut file = std::fs::File::open(
            directory.join("journal.bin"),
        ).map_err(|_| SecureError::InvalidReference)?;

        let mut prefix = [0u8; 76];

        file.read_exact(&mut prefix)
            .map_err(|_| SecureError::InvalidReference)?;

        if prefix[44..76] != identity_record(&registry) {
            return Err(SecureError::RegistryMismatch);
        }

        drop(file);

        let outcome =
            CompactReplay::recover_partial_tail(
                directory,
                state.anchor,
            )?;

        let store = CompactReplay::open(
            directory,
            state.anchor,
        )?;

        if !store.contains(
            state.anchor,
            &identity_record(&registry),
        )? {
            return Err(SecureError::RegistryMismatch);
        }

        if provider.read()? != Some(state) {
            return Err(SecureError::UncertainCommit);
        }

        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::generate_recipient;

    use crate::hybrid_crypto::{
        self,
        HybridSecretKey,
    };

    use crate::hybrid_authentication_r1b::{
        encrypt_authenticated,
    };

    use crate::protocol_security_8b5e::{
        recipient_fingerprint,
    };

    use std::fs::{self, OpenOptions};

    use std::io::Write;

    use std::sync::{Arc, Mutex};

    use std::sync::atomic::{
        AtomicU64,
        Ordering,
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);

    // TEST PROVIDER ONLY.
    //
    // This is an in-memory simulation.
    // It is not durable or rollback resistant.

    #[derive(Default)]
    struct MockData {
        state: Option<TrustedState>,
        fail_read: bool,
        fail_write: bool,
        false_ack: bool,
        lose_ack: bool,
    }

    #[derive(Clone, Default)]
    struct MockStore {
        data: Arc<Mutex<MockData>>,
    }

    impl TrustedAnchorStore for MockStore {

        fn read(
            &self,
        ) -> Result<Option<TrustedState>, AnchorStoreError> {

            let data = self.data.lock().unwrap();

            if data.fail_read {
                return Err(AnchorStoreError::Unavailable);
            }

            Ok(data.state)
        }

        fn compare_and_set(
            &self,
            expected: Option<TrustedState>,
            next: TrustedState,
        ) -> Result<(), AnchorStoreError> {

            let mut data = self.data.lock().unwrap();

            if data.fail_write {
                return Err(AnchorStoreError::Unavailable);
            }

            if data.state != expected {
                return Err(AnchorStoreError::Conflict);
            }

            if data.false_ack {
                return Ok(());
            }

            data.state = Some(next);

            if data.lose_ack {
                return Err(AnchorStoreError::Uncertain);
            }

            Ok(())
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {

        fn new() -> Self {

            let path = std::env::temp_dir().join(
                format!(
                    "novbit-anchor-{}-{}-{}",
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

        fn context(
            &self,
            message: u8,
        ) -> ProtocolContext {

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
        ) -> Vec<u8> {

            encrypt_authenticated(
                &self.sender_public,
                &self.sender_secret,
                &self.recipient_public,
                context,
                b"NOVBIT",
            ).unwrap()
        }

        fn accept(
            &self,
            receiver: &SecureReceiver<MockStore>,
            context: &ProtocolContext,
            envelope: &[u8],
        ) -> Result<SecureAcceptedMessage, SecureError> {

            receiver.accept(
                &self.recipient_secret,
                &self.recipient_public,
                &self.sender_public,
                context,
                envelope,
            )
        }
    }

    fn setup(
        dir: &TestDir,
        capacity: usize,
    ) -> (SecureReceiver<MockStore>, MockStore) {

        let provider = MockStore::default();

        let receiver = SecureReceiver::create(
            &dir.0,
            capacity,
            provider.clone(),
        ).unwrap();

        (receiver, provider)
    }

    #[test]
    fn r1c04_01_identity_committed() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let state = receiver.state().unwrap();

        assert_ne!(state.registry, [0; 32]);

        assert_eq!(state.anchor.generation, 1);

        assert_eq!(provider.read().unwrap(), Some(state));

        let journal = CompactReplay::open(
            &dir.0,
            state.anchor,
        ).unwrap();

        assert!(journal.contains(
            state.anchor,
            &identity_record(&state.registry),
        ).unwrap());
    }

    #[test]
    fn r1c04_02_distinct_registries() {

        let a = TestDir::new();
        let b = TestDir::new();

        let (ra, _) = setup(&a, 8);
        let (rb, _) = setup(&b, 8);

        assert_ne!(
            ra.registry_id(),
            rb.registry_id(),
        );

        assert_ne!(
            ra.state().unwrap().anchor.digest,
            rb.state().unwrap().anchor.digest,
        );
    }

    #[test]
    fn r1c04_03_release_after_confirmation() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let fixture = Fixture::new();

        let context = fixture.context(3);

        let envelope = fixture.envelope(&context);

        let accepted = fixture.accept(
            &receiver,
            &context,
            &envelope,
        ).unwrap();

        assert_eq!(accepted.payload(), b"NOVBIT");

        assert_eq!(
            accepted.state().anchor.generation,
            2,
        );

        assert_eq!(
            provider.read().unwrap(),
            Some(accepted.state()),
        );
    }

    #[test]
    fn r1c04_04_provider_write_failure() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let before = receiver.state().unwrap();

        provider.data.lock().unwrap().fail_write = true;

        let fixture = Fixture::new();

        let context = fixture.context(3);

        let envelope = fixture.envelope(&context);

        assert!(matches!(
            fixture.accept(
                &receiver,
                &context,
                &envelope,
            ),
            Err(SecureError::UncertainCommit),
        ));

        assert_eq!(
            provider.read().unwrap(),
            Some(before),
        );

        assert!(receiver.state().is_err());
    }

    #[test]
    fn r1c04_05_false_acknowledgement() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        provider.data.lock().unwrap().false_ack = true;

        let fixture = Fixture::new();

        let context = fixture.context(3);

        let envelope = fixture.envelope(&context);

        assert!(matches!(
            fixture.accept(
                &receiver,
                &context,
                &envelope,
            ),
            Err(SecureError::UncertainCommit),
        ));
    }

    #[test]
    fn r1c04_06_lost_acknowledgement() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        provider.data.lock().unwrap().lose_ack = true;

        let fixture = Fixture::new();

        let context = fixture.context(3);

        let envelope = fixture.envelope(&context);

        assert!(matches!(
            fixture.accept(
                &receiver,
                &context,
                &envelope,
            ),
            Err(SecureError::UncertainCommit),
        ));

        provider.data.lock().unwrap().lose_ack = false;

        assert_eq!(
            receiver.state().unwrap().anchor.generation,
            2,
        );

        assert!(matches!(
            fixture.accept(
                &receiver,
                &context,
                &envelope,
            ),
            Err(SecureError::Authentication(
                CompactAuthError::Storage(
                    CompactError::Replay,
                ),
            )),
        ));
    }

    #[test]
    fn r1c04_07_provider_unavailable_no_write() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let path = dir.0.join("journal.bin");

        let before = fs::read(&path).unwrap();

        provider.data.lock().unwrap().fail_read = true;

        let fixture = Fixture::new();

        let context = fixture.context(3);

        let envelope = fixture.envelope(&context);

        assert!(matches!(
            fixture.accept(
                &receiver,
                &context,
                &envelope,
            ),
            Err(SecureError::AnchorStore(
                AnchorStoreError::Unavailable,
            )),
        ));

        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn r1c04_08_wrong_registry_refused() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let mut wrong = receiver.registry_id();

        wrong[0] ^= 1;

        assert!(matches!(
            SecureReceiver::open(
                &dir.0,
                wrong,
                provider,
            ),
            Err(SecureError::RegistryMismatch),
        ));
    }

    #[test]
    fn r1c04_09_journal_substitution_refused() {

        let a = TestDir::new();
        let b = TestDir::new();

        let (ra, provider) = setup(&a, 8);

        let (_, _) = setup(&b, 8);

        assert!(SecureReceiver::open(
            &b.0,
            ra.registry_id(),
            provider,
        ).is_err());
    }

    #[test]
    fn r1c04_10_replay_after_reopen() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let registry = receiver.registry_id();

        let fixture = Fixture::new();

        let context = fixture.context(3);

        let envelope = fixture.envelope(&context);

        fixture.accept(
            &receiver,
            &context,
            &envelope,
        ).unwrap();

        drop(receiver);

        let reopened = SecureReceiver::open(
            &dir.0,
            registry,
            provider,
        ).unwrap();

        assert!(matches!(
            fixture.accept(
                &reopened,
                &context,
                &envelope,
            ),
            Err(SecureError::Authentication(
                CompactAuthError::Storage(
                    CompactError::Replay,
                ),
            )),
        ));
    }

    #[test]
    fn r1c04_11_invalid_envelope_no_commit() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let state = receiver.state().unwrap();

        let path = dir.0.join("journal.bin");

        let before = fs::read(&path).unwrap();

        let fixture = Fixture::new();

        let context = fixture.context(3);

        let mut envelope = fixture.envelope(&context);

        let last = envelope.len() - 1;

        envelope[last] ^= 1;

        assert!(matches!(
            fixture.accept(
                &receiver,
                &context,
                &envelope,
            ),
            Err(SecureError::Authentication(
                CompactAuthError::Authentication(_),
            )),
        ));

        assert_eq!(fs::read(path).unwrap(), before);

        assert_eq!(
            provider.read().unwrap(),
            Some(state),
        );
    }

    #[test]
    fn r1c04_12_message_capacity() {

        let dir = TestDir::new();

        let (receiver, _) = setup(&dir, 1);

        let fixture = Fixture::new();

        let first = fixture.context(3);

        let second = fixture.context(4);

        fixture.accept(
            &receiver,
            &first,
            &fixture.envelope(&first),
        ).unwrap();

        assert!(matches!(
            fixture.accept(
                &receiver,
                &second,
                &fixture.envelope(&second),
            ),
            Err(SecureError::Authentication(
                CompactAuthError::Storage(
                    CompactError::Capacity,
                ),
            )),
        ));
    }

    #[test]
    fn r1c04_13_local_rollback_refused() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let path = dir.0.join("journal.bin");

        let original = fs::read(&path).unwrap();

        let fixture = Fixture::new();

        let context = fixture.context(3);

        fixture.accept(
            &receiver,
            &context,
            &fixture.envelope(&context),
        ).unwrap();

        fs::write(path, original).unwrap();

        assert!(SecureReceiver::open(
            &dir.0,
            receiver.registry_id(),
            provider,
        ).is_err());
    }

    #[test]
    fn r1c04_14_recovery_with_trusted_reference() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let fixture = Fixture::new();

        let context = fixture.context(3);

        let envelope = fixture.envelope(&context);

        fixture.accept(
            &receiver,
            &context,
            &envelope,
        ).unwrap();

        let registry = receiver.registry_id();

        let mut file = OpenOptions::new()
            .append(true)
            .open(dir.0.join("journal.bin"))
            .unwrap();

        file.write_all(&[7; 17]).unwrap();

        file.sync_all().unwrap();

        drop(file);
        drop(receiver);

        assert_eq!(
            SecureReceiver::recover_partial(
                &dir.0,
                registry,
                &provider,
            ).unwrap(),
            RecoveryOutcome::PartialTailRemoved {
                bytes: 17,
            },
        );

        let reopened = SecureReceiver::open(
            &dir.0,
            registry,
            provider,
        ).unwrap();

        assert!(matches!(
            fixture.accept(
                &reopened,
                &context,
                &envelope,
            ),
            Err(SecureError::Authentication(
                CompactAuthError::Storage(
                    CompactError::Replay,
                ),
            )),
        ));
    }

    #[test]
    fn r1c04_15_unconfirmed_full_record_preserved() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        provider.data.lock().unwrap().fail_write = true;

        let fixture = Fixture::new();

        let context = fixture.context(3);

        assert!(fixture.accept(
            &receiver,
            &context,
            &fixture.envelope(&context),
        ).is_err());

        let path = dir.0.join("journal.bin");

        let before = fs::read(&path).unwrap();

        assert!(matches!(
            SecureReceiver::recover_partial(
                &dir.0,
                receiver.registry_id(),
                &provider,
            ),
            Err(SecureError::Storage(
                CompactError::UncertainCommit,
            )),
        ));

        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn r1c04_16_missing_reference_refused() {

        let dir = TestDir::new();

        let (receiver, _) = setup(&dir, 8);

        assert!(matches!(
            SecureReceiver::open(
                &dir.0,
                receiver.registry_id(),
                MockStore::default(),
            ),
            Err(SecureError::MissingReference),
        ));
    }

    #[test]
    fn r1c04_17_existing_reference_not_overwritten() {

        let a = TestDir::new();
        let b = TestDir::new();

        let (receiver, provider) = setup(&a, 8);

        let before = receiver.state().unwrap();

        assert!(matches!(
            SecureReceiver::create(
                &b.0,
                8,
                provider.clone(),
            ),
            Err(SecureError::ExistingReference),
        ));

        assert!(!b.0.exists());

        assert_eq!(
            provider.read().unwrap(),
            Some(before),
        );
    }

    #[test]
    fn r1c04_18_invalid_capacity() {

        let dir = TestDir::new();

        assert!(matches!(
            SecureReceiver::create(
                &dir.0,
                0,
                MockStore::default(),
            ),
            Err(SecureError::InvalidCapacity),
        ));

        assert!(matches!(
            SecureReceiver::create(
                &dir.0,
                65536,
                MockStore::default(),
            ),
            Err(SecureError::InvalidCapacity),
        ));

        assert!(!dir.0.exists());
    }

    #[test]
    fn r1c04_19_nonmonotonic_reference_refused() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let before = receiver.state().unwrap();

        assert!(matches!(
            confirm(
                &provider,
                Some(before),
                before,
            ),
            Err(SecureError::InvalidReference),
        ));

        let mut skipped = before;

        skipped.anchor.generation += 2;

        assert!(matches!(
            confirm(
                &provider,
                Some(before),
                skipped,
            ),
            Err(SecureError::InvalidReference),
        ));

        assert_eq!(
            provider.read().unwrap(),
            Some(before),
        );
    }

    #[test]
    fn r1c04_20_atomic_reference_conflict() {

        let dir = TestDir::new();

        let (receiver, provider) = setup(&dir, 8);

        let before = receiver.state().unwrap();

        let mut next = before;

        next.anchor.generation += 1;

        next.anchor.digest[0] ^= 1;

        assert!(provider.compare_and_set(
            Some(before),
            next,
        ).is_ok());

        let mut conflicting = next;

        conflicting.anchor.digest[1] ^= 1;

        assert_eq!(
            provider.compare_and_set(
                Some(before),
                conflicting,
            ),
            Err(AnchorStoreError::Conflict),
        );

        assert_eq!(
            provider.read().unwrap(),
            Some(next),
        );
    }
}