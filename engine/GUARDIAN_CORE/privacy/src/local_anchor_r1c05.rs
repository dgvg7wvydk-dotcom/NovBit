use crate::persistent_replay_r1c::Anchor;

use crate::secure_anchor_r1c04::{
    AnchorStoreError,
    TrustedAnchorStore,
    TrustedState,
};

use sha2::{Digest, Sha256};

use std::fs::{self, File, OpenOptions};

use std::io::{Read, Write};

use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"NOVBANC1";

const DOMAIN: &[u8] =
    b"NOVBIT/LOCAL-ANCHOR-JOURNAL/V1";

const RECORD_SIZE: usize = 144;

const MAX_RECORDS: usize = 65536;

const MAX_BYTES: usize =
    RECORD_SIZE * MAX_RECORDS;

// This local backend detects accidental corruption
// and inconsistent histories.
//
// It does NOT provide independent rollback resistance.
// An attacker restoring both journals may evade it.
//
// Production use requires an independent trust anchor.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalError {
    Io,
    Busy,
    Corrupt,
    Missing,
    Conflict,
    Capacity,
    Uncertain,
}

fn digest(bytes: &[u8]) -> [u8; 32] {

    let mut hash = Sha256::new();

    hash.update(DOMAIN);
    hash.update(bytes);

    hash.finalize().into()
}

fn encode(
    state: TrustedState,
    previous: [u8; 32],
) -> [u8; RECORD_SIZE] {

    let mut bytes = [0u8; RECORD_SIZE];

    bytes[0..8].copy_from_slice(MAGIC);

    bytes[8..40].copy_from_slice(
        &state.registry,
    );

    bytes[40..48].copy_from_slice(
        &state.anchor.generation.to_be_bytes(),
    );

    bytes[48..80].copy_from_slice(
        &state.anchor.digest,
    );

    bytes[80..112].copy_from_slice(
        &previous,
    );

    let checksum = digest(&bytes[..112]);

    bytes[112..144].copy_from_slice(
        &checksum,
    );

    bytes
}

struct Loaded {
    state: Option<TrustedState>,
    checksum: [u8; 32],
    count: usize,
}

fn decode(
    bytes: &[u8],
) -> Result<Loaded, LocalError> {

    if bytes.len() > MAX_BYTES {
        return Err(LocalError::Capacity);
    }

    if bytes.len() % RECORD_SIZE != 0 {
        return Err(LocalError::Uncertain);
    }

    let mut previous = [0u8; 32];

    let mut latest: Option<TrustedState> = None;

    let mut count = 0usize;

    for record in bytes.chunks_exact(RECORD_SIZE) {

        if &record[0..8] != MAGIC {
            return Err(LocalError::Corrupt);
        }

        if record[80..112] != previous {
            return Err(LocalError::Corrupt);
        }

        let checksum = digest(&record[..112]);

        if record[112..144] != checksum {
            return Err(LocalError::Corrupt);
        }

        let registry: [u8; 32] =
            record[8..40].try_into().unwrap();

        let generation = u64::from_be_bytes(
            record[40..48].try_into().unwrap(),
        );

        let anchor_digest: [u8; 32] =
            record[48..80].try_into().unwrap();

        count += 1;

        if registry == [0; 32]
            || anchor_digest == [0; 32]
            || generation != count as u64
        {
            return Err(LocalError::Corrupt);
        }

        if let Some(old) = latest {

            if old.registry != registry {
                return Err(LocalError::Corrupt);
            }
        }

        latest = Some(TrustedState {
            registry,
            anchor: Anchor {
                generation,
                digest: anchor_digest,
            },
        });

        previous = checksum;
    }

    Ok(Loaded {
        state: latest,
        checksum: previous,
        count,
    })
}

pub struct LocalAnchorStore {
    directory: PathBuf,
}

impl LocalAnchorStore {

    pub fn create(
        directory: &Path,
    ) -> Result<Self, LocalError> {

        fs::create_dir(directory)
            .map_err(|_| LocalError::Io)?;

        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.join("anchor.lock"))
            .map_err(|_| LocalError::Io)?;

        lock.sync_all()
            .map_err(|_| LocalError::Uncertain)?;

        let journal = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join("anchors.bin"))
            .map_err(|_| LocalError::Io)?;

        journal.sync_all()
            .map_err(|_| LocalError::Uncertain)?;

        #[cfg(unix)]
        File::open(directory)
            .and_then(|file| file.sync_all())
            .map_err(|_| LocalError::Uncertain)?;

        Ok(Self {
            directory: directory.to_path_buf(),
        })
    }

    pub fn open(
        directory: &Path,
    ) -> Result<Self, LocalError> {

        let store = Self {
            directory: directory.to_path_buf(),
        };

        store.inspect()?;

        Ok(store)
    }

    fn lock(&self) -> Result<File, LocalError> {

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.directory.join("anchor.lock"))
            .map_err(|_| LocalError::Missing)?;

        // OS-managed lock. The operating system
        // releases it when the handle is closed.
        // Never delete the lock file during use.

        file.try_lock()
            .map_err(|_| LocalError::Busy)?;

        Ok(file)
    }

    fn load(&self) -> Result<Loaded, LocalError> {

        let file = File::open(
            self.directory.join("anchors.bin"),
        ).map_err(|_| LocalError::Missing)?;

        let mut bytes = Vec::new();

        file.take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| LocalError::Io)?;

        decode(&bytes)
    }

    pub fn inspect(
        &self,
    ) -> Result<Option<TrustedState>, LocalError> {

        let _lock = self.lock()?;

        Ok(self.load()?.state)
    }

    fn update(
        &self,
        expected: Option<TrustedState>,
        next: TrustedState,
    ) -> Result<(), LocalError> {

        let _lock = self.lock()?;

        let loaded = self.load()?;

        if loaded.state != expected {
            return Err(LocalError::Conflict);
        }

        if loaded.count >= MAX_RECORDS {
            return Err(LocalError::Capacity);
        }

        if next.registry == [0; 32]
            || next.anchor.digest == [0; 32]
            || next.anchor.generation
                != loaded.count as u64 + 1
        {
            return Err(LocalError::Conflict);
        }

        if let Some(old) = expected {

            if old.registry != next.registry {
                return Err(LocalError::Conflict);
            }
        }

        let record = encode(
            next,
            loaded.checksum,
        );

        let mut journal = OpenOptions::new()
            .append(true)
            .open(self.directory.join("anchors.bin"))
            .map_err(|_| LocalError::Io)?;

        journal.write_all(&record)
            .map_err(|_| LocalError::Uncertain)?;

        journal.sync_all()
            .map_err(|_| LocalError::Uncertain)?;

        if self.load()?.state != Some(next) {
            return Err(LocalError::Uncertain);
        }

        Ok(())
    }
}

fn provider_error(
    error: LocalError,
) -> AnchorStoreError {

    match error {

        LocalError::Conflict =>
            AnchorStoreError::Conflict,

        LocalError::Corrupt
        | LocalError::Uncertain =>
            AnchorStoreError::Uncertain,

        _ => AnchorStoreError::Unavailable,
    }
}

impl TrustedAnchorStore for LocalAnchorStore {

    fn read(
        &self,
    ) -> Result<Option<TrustedState>, AnchorStoreError> {

        self.inspect().map_err(provider_error)
    }

    fn compare_and_set(
        &self,
        expected: Option<TrustedState>,
        next: TrustedState,
    ) -> Result<(), AnchorStoreError> {

        self.update(expected, next)
            .map_err(provider_error)
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::secure_anchor_r1c04::{
        SecureReceiver,
        SecureError,
    };

    use crate::compact_auth_r1c03c::CompactAuthError;

    use crate::compact_replay_r1c03::CompactError;

    use crate::generate_recipient;

    use crate::hybrid_crypto;

    use crate::hybrid_authentication_r1b::{
        encrypt_authenticated,
    };

    use crate::protocol_security_8b5e::{
        ProtocolContext,
        recipient_fingerprint,
    };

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
                    "novbit-local-anchor-{}-{}-{}",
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

            fs::create_dir(&path).unwrap();

            Self(path)
        }

        fn anchors(&self) -> PathBuf {
            self.0.join("anchors")
        }

        fn messages(&self) -> PathBuf {
            self.0.join("messages")
        }
    }

    impl Drop for TestDir {

        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn state(generation: u64) -> TrustedState {

        TrustedState {
            registry: [7; 32],
            anchor: Anchor {
                generation,
                digest: [generation as u8; 32],
            },
        }
    }

    #[test]
    fn r1c05_01_persistent_creation() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        assert_eq!(store.inspect().unwrap(), None);

        store.update(None, state(1)).unwrap();

        assert_eq!(
            store.inspect().unwrap(),
            Some(state(1)),
        );
    }

    #[test]
    fn r1c05_02_reopen_from_disk() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        store.update(None, state(1)).unwrap();

        drop(store);

        let reopened =
            LocalAnchorStore::open(
                &dir.anchors(),
            ).unwrap();

        assert_eq!(
            reopened.inspect().unwrap(),
            Some(state(1)),
        );

        reopened.update(
            Some(state(1)),
            state(2),
        ).unwrap();

        assert_eq!(
            reopened.inspect().unwrap(),
            Some(state(2)),
        );
    }

    #[test]
    fn r1c05_03_stale_reference() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        store.update(None, state(1)).unwrap();

        assert_eq!(
            store.update(None, state(2)),
            Err(LocalError::Conflict),
        );
    }

    #[test]
    fn r1c05_04_skipped_generation() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        store.update(None, state(1)).unwrap();

        assert_eq!(
            store.update(
                Some(state(1)),
                state(3),
            ),
            Err(LocalError::Conflict),
        );
    }

    #[test]
    fn r1c05_05_registry_substitution() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        store.update(None, state(1)).unwrap();

        let mut wrong = state(2);

        wrong.registry[0] ^= 1;

        assert_eq!(
            store.update(
                Some(state(1)),
                wrong,
            ),
            Err(LocalError::Conflict),
        );
    }

    #[test]
    fn r1c05_06_corrupted_reference() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        store.update(None, state(1)).unwrap();

        let path =
            dir.anchors().join("anchors.bin");

        let mut bytes = fs::read(&path).unwrap();

        bytes[60] ^= 1;

        fs::write(&path, &bytes).unwrap();

        assert_eq!(
            store.inspect(),
            Err(LocalError::Corrupt),
        );

        assert_eq!(
            fs::read(path).unwrap(),
            bytes,
        );
    }

    #[test]
    fn r1c05_07_partial_reference_preserved() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        store.update(None, state(1)).unwrap();

        let path =
            dir.anchors().join("anchors.bin");

        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();

        file.write_all(&[9; 17]).unwrap();

        file.sync_all().unwrap();

        drop(file);

        let before = fs::read(&path).unwrap();

        assert_eq!(
            store.inspect(),
            Err(LocalError::Uncertain),
        );

        assert_eq!(
            fs::read(path).unwrap(),
            before,
        );
    }

    #[test]
    fn r1c05_08_os_lock_release() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        let lock = store.lock().unwrap();

        assert_eq!(
            store.inspect(),
            Err(LocalError::Busy),
        );

        drop(lock);

        assert_eq!(
            store.inspect().unwrap(),
            None,
        );
    }

    #[test]
    fn r1c05_09_no_overwrite() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        store.update(None, state(1)).unwrap();

        assert!(
            LocalAnchorStore::create(
                &dir.anchors(),
            ).is_err()
        );

        assert_eq!(
            store.inspect().unwrap(),
            Some(state(1)),
        );
    }

    #[test]
    fn r1c05_10_linear_storage() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        let mut previous = None;

        for generation in 1..=128 {

            let next = state(generation);

            store.update(previous, next).unwrap();

            previous = Some(next);
        }

        assert_eq!(
            fs::metadata(
                dir.anchors().join("anchors.bin"),
            ).unwrap().len(),
            128 * RECORD_SIZE as u64,
        );
    }

    #[test]
    fn r1c05_11_record_reordering() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        store.update(None, state(1)).unwrap();

        store.update(
            Some(state(1)),
            state(2),
        ).unwrap();

        let path =
            dir.anchors().join("anchors.bin");

        let bytes = fs::read(&path).unwrap();

        let mut reordered = Vec::new();

        reordered.extend_from_slice(
            &bytes[RECORD_SIZE..],
        );

        reordered.extend_from_slice(
            &bytes[..RECORD_SIZE],
        );

        fs::write(path, reordered).unwrap();

        assert_eq!(
            store.inspect(),
            Err(LocalError::Corrupt),
        );
    }

    #[test]
    fn r1c05_12_missing_journal() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        fs::remove_file(
            dir.anchors().join("anchors.bin"),
        ).unwrap();

        assert_eq!(
            store.inspect(),
            Err(LocalError::Missing),
        );
    }

    #[test]
    fn r1c05_13_integrated_receiver_restart() {

        let dir = TestDir::new();

        let provider =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        let receiver = SecureReceiver::create(
            &dir.messages(),
            8,
            provider,
        ).unwrap();

        let registry = receiver.registry_id();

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

        let envelope = encrypt_authenticated(
            &sender_public,
            &sender_secret,
            &recipient_public,
            &context,
            b"NOVBIT PERSISTENCE",
        ).unwrap();

        let accepted = receiver.accept(
            &recipient_secret,
            &recipient_public,
            &sender_public,
            &context,
            &envelope,
        ).unwrap();

        assert_eq!(
            accepted.payload(),
            b"NOVBIT PERSISTENCE",
        );

        let confirmed = accepted.state();

        drop(accepted);
        drop(receiver);

        let provider =
            LocalAnchorStore::open(
                &dir.anchors(),
            ).unwrap();

        assert_eq!(
            provider.inspect().unwrap(),
            Some(confirmed),
        );

        let reopened = SecureReceiver::open(
            &dir.messages(),
            registry,
            provider,
        ).unwrap();

        assert!(matches!(
            reopened.accept(
                &recipient_secret,
                &recipient_public,
                &sender_public,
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
    fn r1c05_14_concurrent_reference_conflict() {

        let dir = TestDir::new();

        let first =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        first.update(None, state(1)).unwrap();

        let second =
            LocalAnchorStore::open(
                &dir.anchors(),
            ).unwrap();

        first.update(
            Some(state(1)),
            state(2),
        ).unwrap();

        assert_eq!(
            second.update(
                Some(state(1)),
                state(2),
            ),
            Err(LocalError::Conflict),
        );
    }

    #[test]
    fn r1c05_15_local_rollback_limitation() {

        // Explicitly document the security boundary:
        // a valid older local prefix is not detectable
        // without an independent trusted reference.

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        store.update(None, state(1)).unwrap();

        let path =
            dir.anchors().join("anchors.bin");

        let old = fs::read(&path).unwrap();

        store.update(
            Some(state(1)),
            state(2),
        ).unwrap();

        fs::write(path, old).unwrap();

        assert_eq!(
            store.inspect().unwrap(),
            Some(state(1)),
        );
    }

    #[test]
    fn r1c05_16_inconsistent_journals_blocked() {

        let dir = TestDir::new();

        let provider =
            LocalAnchorStore::create(
                &dir.anchors(),
            ).unwrap();

        let receiver = SecureReceiver::create(
            &dir.messages(),
            8,
            provider,
        ).unwrap();

        let registry = receiver.registry_id();

        let current = receiver.state().unwrap();

        drop(receiver);

        let provider =
            LocalAnchorStore::open(
                &dir.anchors(),
            ).unwrap();

        let mut inconsistent = current;

        inconsistent.anchor.generation += 1;

        inconsistent.anchor.digest[0] ^= 1;

        provider.update(
            Some(current),
            inconsistent,
        ).unwrap();

        assert!(
            SecureReceiver::open(
                &dir.messages(),
                registry,
                provider,
            ).is_err()
        );
    }
}