use sha2::{Digest, Sha256};

use std::collections::BTreeSet;

use std::fs::{self, File, OpenOptions};

use std::io::{Read, Write};

use std::path::{Path, PathBuf};

use crate::persistent_replay_r1c::{
    Anchor,
    ReplayId,
};

const MAGIC: &[u8; 8] = b"NOVBRPL2";

const HEADER_DOMAIN: &[u8] =
    b"NOVBIT/COMPACT-REPLAY/HEADER/V1";

const RECORD_DOMAIN: &[u8] =
    b"NOVBIT/COMPACT-REPLAY/RECORD/V1";

pub const MAX_ENTRIES: usize = 65_536;

pub const HEADER_SIZE: usize = 44;

pub const RECORD_SIZE: usize = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactError {
    Io,
    Busy,
    Exists,
    Missing,
    Corrupt,
    AnchorMismatch,
    Replay,
    Capacity,
    InvalidCapacity,
    InvalidId,
    UncertainCommit,
}

struct Lock {
    path: PathBuf,
    file: Option<File>,
}

impl Lock {
    fn acquire(dir: &Path) -> Result<Self, CompactError> {
        let path = dir.join("writer.lock");

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                if error.kind()
                    == std::io::ErrorKind::AlreadyExists
                {
                    CompactError::Busy
                } else {
                    CompactError::Io
                }
            })?;

        Ok(Self {
            path,
            file: Some(file),
        })
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        drop(self.file.take());

        let _ = fs::remove_file(&self.path);
    }
}

fn hash_header(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();

    hash.update(HEADER_DOMAIN);
    hash.update(bytes);

    hash.finalize().into()
}

fn hash_record(
    generation: u64,
    previous: &[u8; 32],
    id: &ReplayId,
) -> [u8; 32] {
    let mut hash = Sha256::new();

    hash.update(RECORD_DOMAIN);
    hash.update(generation.to_be_bytes());
    hash.update(previous);
    hash.update(id);

    hash.finalize().into()
}

struct State {
    capacity: usize,
    entries: BTreeSet<ReplayId>,
    anchor: Anchor,
}

fn journal(dir: &Path) -> PathBuf {
    dir.join("journal.bin")
}

fn load(dir: &Path) -> Result<State, CompactError> {
    let path = journal(dir);

    let file = File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            CompactError::Missing
        } else {
            CompactError::Io
        }
    })?;

    let maximum =
        HEADER_SIZE + MAX_ENTRIES * RECORD_SIZE;

    let mut bytes = Vec::new();

    file.take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| CompactError::Io)?;

    if bytes.len() < HEADER_SIZE
        || bytes.len() > maximum
        || &bytes[..8] != MAGIC
    {
        return Err(CompactError::Corrupt);
    }

    let capacity = u32::from_be_bytes(
        bytes[8..12].try_into()
            .map_err(|_| CompactError::Corrupt)?,
    ) as usize;

    if capacity == 0 || capacity > MAX_ENTRIES {
        return Err(CompactError::Corrupt);
    }

    let initial = hash_header(&bytes[..12]);

    if initial.as_slice() != &bytes[12..44] {
        return Err(CompactError::Corrupt);
    }

    let body = &bytes[HEADER_SIZE..];

    if body.len() % RECORD_SIZE != 0 {
        return Err(CompactError::UncertainCommit);
    }

    if body.len() / RECORD_SIZE > capacity {
        return Err(CompactError::Corrupt);
    }

    let mut entries = BTreeSet::new();

    let mut anchor = Anchor {
        generation: 0,
        digest: initial,
    };

    for record in body.chunks_exact(RECORD_SIZE) {

        let id: ReplayId = record[..32]
            .try_into()
            .map_err(|_| CompactError::Corrupt)?;

        let previous: [u8; 32] = record[32..64]
            .try_into()
            .map_err(|_| CompactError::Corrupt)?;

        let stored: [u8; 32] = record[64..96]
            .try_into()
            .map_err(|_| CompactError::Corrupt)?;

        let generation = anchor.generation + 1;

        if id == [0; 32]
            || previous != anchor.digest
            || stored != hash_record(
                generation,
                &previous,
                &id,
            )
            || !entries.insert(id)
        {
            return Err(CompactError::Corrupt);
        }

        anchor = Anchor {
            generation,
            digest: stored,
        };
    }

    Ok(State {
        capacity,
        entries,
        anchor,
    })
}

pub struct CompactReplay {
    directory: PathBuf,
}

impl CompactReplay {
    pub fn create(
        directory: &Path,
        capacity: usize,
    ) -> Result<(Self, Anchor), CompactError> {

        if capacity == 0 || capacity > MAX_ENTRIES {
            return Err(CompactError::InvalidCapacity);
        }

        fs::create_dir(directory).map_err(|error| {
            if error.kind()
                == std::io::ErrorKind::AlreadyExists
            {
                CompactError::Exists
            } else {
                CompactError::Io
            }
        })?;

        let _lock = Lock::acquire(directory)?;

        let mut header = Vec::with_capacity(HEADER_SIZE);

        header.extend_from_slice(MAGIC);

        header.extend_from_slice(
            &(capacity as u32).to_be_bytes(),
        );

        let digest = hash_header(&header);

        header.extend_from_slice(&digest);

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(journal(directory))
            .map_err(|_| CompactError::Io)?;

        file.write_all(&header)
            .map_err(|_| CompactError::UncertainCommit)?;

        file.sync_all()
            .map_err(|_| CompactError::UncertainCommit)?;

        #[cfg(unix)]
        {
            File::open(directory)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| CompactError::UncertainCommit)?;
        }

        Ok((
            Self {
                directory: directory.to_path_buf(),
            },
            Anchor {
                generation: 0,
                digest,
            },
        ))
    }

    pub fn open(
        directory: &Path,
        expected: Anchor,
    ) -> Result<Self, CompactError> {

        if !directory.is_dir() {
            return Err(CompactError::Missing);
        }

        let _lock = Lock::acquire(directory)?;

        let state = load(directory)?;

        if state.anchor != expected {
            return Err(CompactError::AnchorMismatch);
        }

        Ok(Self {
            directory: directory.to_path_buf(),
        })
    }

    pub fn contains(
        &self,
        expected: Anchor,
        id: &ReplayId,
    ) -> Result<bool, CompactError> {

        let _lock = Lock::acquire(&self.directory)?;

        let state = load(&self.directory)?;

        if state.anchor != expected {
            return Err(CompactError::AnchorMismatch);
        }

        Ok(state.entries.contains(id))
    }

    // Only call after successful authentication.
    // The returned anchor must be retained independently.
    pub fn record(
        &self,
        expected: Anchor,
        id: ReplayId,
    ) -> Result<Anchor, CompactError> {

        if id == [0; 32] {
            return Err(CompactError::InvalidId);
        }

        let _lock = Lock::acquire(&self.directory)?;

        let state = load(&self.directory)?;

        if state.anchor != expected {
            return Err(CompactError::AnchorMismatch);
        }

        if state.entries.contains(&id) {
            return Err(CompactError::Replay);
        }

        if state.entries.len() >= state.capacity {
            return Err(CompactError::Capacity);
        }

        let generation = expected.generation + 1;

        let digest = hash_record(
            generation,
            &expected.digest,
            &id,
        );

        let mut record = [0u8; RECORD_SIZE];

        record[..32].copy_from_slice(&id);

        record[32..64].copy_from_slice(
            &expected.digest,
        );

        record[64..96].copy_from_slice(&digest);

        let mut file = OpenOptions::new()
            .append(true)
            .open(journal(&self.directory))
            .map_err(|_| CompactError::Io)?;

        file.write_all(&record)
            .map_err(|_| CompactError::UncertainCommit)?;

        file.sync_all()
            .map_err(|_| CompactError::UncertainCommit)?;

        Ok(Anchor {
            generation,
            digest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                    "novbit-compact-{}-{}-{}",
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

    fn id(number: u64) -> ReplayId {
        let mut value = [0u8; 32];

        value[..8].copy_from_slice(
            &number.to_be_bytes(),
        );

        value
    }

    #[test]
    fn r1c03a_01_create_record() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, id(1)).unwrap();

        assert_eq!(a1.generation, 1);

        assert!(store.contains(a1, &id(1)).unwrap());
    }

    #[test]
    fn r1c03a_02_reopen() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, id(1)).unwrap();

        drop(store);

        let reopened =
            CompactReplay::open(&dir.0, a1).unwrap();

        assert!(reopened.contains(a1, &id(1)).unwrap());
    }

    #[test]
    fn r1c03a_03_duplicate() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, id(1)).unwrap();

        assert_eq!(
            store.record(a1, id(1)),
            Err(CompactError::Replay),
        );

        assert_eq!(
            fs::metadata(journal(&dir.0))
                .unwrap().len(),
            (HEADER_SIZE + RECORD_SIZE) as u64,
        );
    }

    #[test]
    fn r1c03a_04_capacity() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 1).unwrap();

        let a1 = store.record(a0, id(1)).unwrap();

        assert_eq!(
            store.record(a1, id(2)),
            Err(CompactError::Capacity),
        );
    }

    #[test]
    fn r1c03a_05_corrupted_record() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, id(1)).unwrap();

        let path = journal(&dir.0);

        let mut bytes = fs::read(&path).unwrap();

        bytes[HEADER_SIZE + 10] ^= 1;

        fs::write(path, bytes).unwrap();

        assert!(matches!(
            CompactReplay::open(&dir.0, a1),
            Err(CompactError::Corrupt),
        ));
    }

    #[test]
    fn r1c03a_06_partial_write() {
        let dir = TestDir::new();

        let (_, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let mut file = OpenOptions::new()
            .append(true)
            .open(journal(&dir.0))
            .unwrap();

        file.write_all(&[9; 17]).unwrap();

        file.sync_all().unwrap();

        drop(file);

        assert!(matches!(
            CompactReplay::open(&dir.0, a0),
            Err(CompactError::UncertainCommit),
        ));
    }

    #[test]
    fn r1c03a_07_rollback() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, id(1)).unwrap();

        let file = OpenOptions::new()
            .write(true)
            .open(journal(&dir.0))
            .unwrap();

        file.set_len(HEADER_SIZE as u64).unwrap();

        drop(file);

        assert!(matches!(
            CompactReplay::open(&dir.0, a1),
            Err(CompactError::AnchorMismatch),
        ));
    }

    #[test]
    fn r1c03a_08_stale_anchor() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, id(1)).unwrap();

        assert_eq!(
            store.record(a0, id(2)),
            Err(CompactError::AnchorMismatch),
        );

        assert!(!store.contains(a1, &id(2)).unwrap());
    }

    #[test]
    fn r1c03a_09_corrupted_header() {
        let dir = TestDir::new();

        let (_, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let path = journal(&dir.0);

        let mut bytes = fs::read(&path).unwrap();

        bytes[12] ^= 1;

        fs::write(path, bytes).unwrap();

        assert!(matches!(
            CompactReplay::open(&dir.0, a0),
            Err(CompactError::Corrupt),
        ));
    }

    #[test]
    fn r1c03a_10_lock() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let lock = Lock::acquire(&dir.0).unwrap();

        assert_eq!(
            store.record(a0, id(1)),
            Err(CompactError::Busy),
        );

        drop(lock);

        assert!(store.record(a0, id(1)).is_ok());
    }

    #[test]
    fn r1c03a_11_missing_journal() {
        let dir = TestDir::new();

        let (_, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        fs::remove_file(journal(&dir.0)).unwrap();

        assert!(matches!(
            CompactReplay::open(&dir.0, a0),
            Err(CompactError::Missing),
        ));
    }

    #[test]
    fn r1c03a_12_invalid_input() {
        let dir = TestDir::new();

        assert!(matches!(
            CompactReplay::create(&dir.0, 0),
            Err(CompactError::InvalidCapacity),
        ));

        assert!(matches!(
            CompactReplay::create(
                &dir.0,
                MAX_ENTRIES + 1,
            ),
            Err(CompactError::InvalidCapacity),
        ));

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        assert_eq!(
            store.record(a0, [0; 32]),
            Err(CompactError::InvalidId),
        );

        assert!(matches!(
            CompactReplay::create(&dir.0, 8),
            Err(CompactError::Exists),
        ));
    }

    #[test]
    fn r1c03a_13_linear_storage() {
        let dir = TestDir::new();

        let (store, mut anchor) =
            CompactReplay::create(&dir.0, 256).unwrap();

        for number in 1..=256 {
            anchor = store.record(
                anchor,
                id(number),
            ).unwrap();
        }

        let actual = fs::metadata(
            journal(&dir.0),
        ).unwrap().len();

        let expected =
            (HEADER_SIZE + 256 * RECORD_SIZE) as u64;

        assert_eq!(actual, expected);

        assert_eq!(actual, 24_620);

        assert_eq!(anchor.generation, 256);

        println!("COMPACT_BYTES={actual}");

        let reopened =
            CompactReplay::open(&dir.0, anchor).unwrap();

        assert!(reopened.contains(
            anchor,
            &id(256),
        ).unwrap());
    }

    #[test]
    fn r1c03a_14_forged_hash_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, id(1)).unwrap();

        let path = journal(&dir.0);

        let mut bytes = fs::read(&path).unwrap();

        let forged = id(2);

        let digest = hash_record(
            1,
            &a0.digest,
            &forged,
        );

        bytes[HEADER_SIZE..HEADER_SIZE + 32]
            .copy_from_slice(&forged);

        bytes[HEADER_SIZE + 64..HEADER_SIZE + 96]
            .copy_from_slice(&digest);

        fs::write(path, bytes).unwrap();

        assert!(matches!(
            CompactReplay::open(&dir.0, a1),
            Err(CompactError::AnchorMismatch),
        ));
    }

    #[test]
    fn r1c03a_15_concurrent_writers() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let other =
            CompactReplay::open(&dir.0, a0).unwrap();

        let barrier = std::sync::Barrier::new(2);

        let (first, second) = std::thread::scope(|scope| {
            let left = scope.spawn(|| {
                barrier.wait();

                store.record(a0, id(1))
            });

            let right = scope.spawn(|| {
                barrier.wait();

                other.record(a0, id(2))
            });

            (left.join().unwrap(), right.join().unwrap())
        });

        assert_eq!(
            usize::from(first.is_ok()) +
            usize::from(second.is_ok()),
            1,
        );

        let (winner, loser) = if first.is_ok() {
            (first.unwrap(), second.unwrap_err())
        } else {
            (second.unwrap(), first.unwrap_err())
        };

        assert!(matches!(
            loser,
            CompactError::Busy |
            CompactError::AnchorMismatch,
        ));

        assert!(CompactReplay::open(
            &dir.0,
            winner,
        ).is_ok());
    }

    #[test]
    fn r1c03a_16_record_reordering() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, id(1)).unwrap();

        let a2 = store.record(a1, id(2)).unwrap();

        let path = journal(&dir.0);

        let mut bytes = fs::read(&path).unwrap();

        let first = bytes[
            HEADER_SIZE..
            HEADER_SIZE + RECORD_SIZE
        ].to_vec();

        let second = bytes[
            HEADER_SIZE + RECORD_SIZE..
            HEADER_SIZE + 2 * RECORD_SIZE
        ].to_vec();

        bytes[
            HEADER_SIZE..
            HEADER_SIZE + RECORD_SIZE
        ].copy_from_slice(&second);

        bytes[
            HEADER_SIZE + RECORD_SIZE..
            HEADER_SIZE + 2 * RECORD_SIZE
        ].copy_from_slice(&first);

        fs::write(path, bytes).unwrap();

        assert!(matches!(
            CompactReplay::open(&dir.0, a2),
            Err(CompactError::Corrupt),
        ));
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryOutcome {
    Clean,
    PartialTailRemoved { bytes: usize },
}

impl CompactReplay {

    // Recovery requires a trusted external anchor.
    //
    // Only an incomplete suffix strictly after that
    // anchor may be removed.
    //
    // A complete unanchored record is never discarded.
    // A stale writer lock is never removed automatically.

    pub fn recover_partial_tail(
        directory: &Path,
        expected: Anchor,
    ) -> Result<RecoveryOutcome, CompactError> {

        if !directory.is_dir() {
            return Err(CompactError::Missing);
        }

        if expected.generation > MAX_ENTRIES as u64 {
            return Err(CompactError::AnchorMismatch);
        }

        let _lock = Lock::acquire(directory)?;

        let path = journal(directory);

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|error| {
                if error.kind()
                    == std::io::ErrorKind::NotFound
                {
                    CompactError::Missing
                } else {
                    CompactError::Io
                }
            })?;

        let maximum =
            HEADER_SIZE + MAX_ENTRIES * RECORD_SIZE;

        let mut bytes = Vec::new();

        (&mut file)
            .take((maximum + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| CompactError::Io)?;

        if bytes.len() < HEADER_SIZE
            || bytes.len() > maximum
            || &bytes[..8] != MAGIC
        {
            return Err(CompactError::Corrupt);
        }

        let capacity = u32::from_be_bytes(
            bytes[8..12].try_into()
                .map_err(|_| CompactError::Corrupt)?,
        ) as usize;

        if capacity == 0 || capacity > MAX_ENTRIES {
            return Err(CompactError::Corrupt);
        }

        if expected.generation > capacity as u64 {
            return Err(CompactError::AnchorMismatch);
        }

        let initial = hash_header(&bytes[..12]);

        if initial.as_slice() != &bytes[12..44] {
            return Err(CompactError::Corrupt);
        }

        let trusted_length =
            HEADER_SIZE
            + expected.generation as usize * RECORD_SIZE;

        if bytes.len() < trusted_length {
            return Err(CompactError::AnchorMismatch);
        }

        let extra = bytes.len() - trusted_length;

        // A complete extra record may represent a
        // committed operation whose anchor was lost.
        // Never discard it automatically.

        if extra >= RECORD_SIZE {
            return Err(CompactError::UncertainCommit);
        }

        if extra > 0
            && expected.generation == capacity as u64
        {
            return Err(CompactError::Corrupt);
        }

        let mut entries = BTreeSet::new();

        let mut anchor = Anchor {
            generation: 0,
            digest: initial,
        };

        // Verify every record in the trusted prefix
        // before making any change to the journal.

        for record in bytes[
            HEADER_SIZE..trusted_length
        ].chunks_exact(RECORD_SIZE) {

            let id: ReplayId = record[..32]
                .try_into()
                .map_err(|_| CompactError::Corrupt)?;

            let previous: [u8; 32] = record[32..64]
                .try_into()
                .map_err(|_| CompactError::Corrupt)?;

            let stored: [u8; 32] = record[64..96]
                .try_into()
                .map_err(|_| CompactError::Corrupt)?;

            let generation = anchor.generation + 1;

            if id == [0; 32]
                || previous != anchor.digest
                || stored != hash_record(
                    generation,
                    &previous,
                    &id,
                )
                || !entries.insert(id)
            {
                return Err(CompactError::Corrupt);
            }

            anchor = Anchor {
                generation,
                digest: stored,
            };
        }

        if anchor != expected {
            return Err(CompactError::AnchorMismatch);
        }

        if extra == 0 {
            return Ok(RecoveryOutcome::Clean);
        }

        // Preserve the original journal before repair.
        // A previous recovery backup is never overwritten.

        let evidence = directory.join(
            "recovery-evidence.bin"
        );

        let mut backup = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&evidence)
            .map_err(|_| CompactError::UncertainCommit)?;

        backup.write_all(&bytes)
            .map_err(|_| CompactError::UncertainCommit)?;

        backup.sync_all()
            .map_err(|_| CompactError::UncertainCommit)?;

        drop(backup);

        #[cfg(unix)]
        {
            File::open(directory)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| CompactError::UncertainCommit)?;
        }

        // Remove only the incomplete unanchored suffix.

        file.set_len(trusted_length as u64)
            .map_err(|_| CompactError::UncertainCommit)?;

        file.sync_all()
            .map_err(|_| CompactError::UncertainCommit)?;

        drop(file);

        let verified = load(directory)?;

        if verified.anchor != expected {
            return Err(CompactError::UncertainCommit);
        }

        Ok(RecoveryOutcome::PartialTailRemoved {
            bytes: extra,
        })
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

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
                    "novbit-recovery-{}-{}-{}",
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

    fn append_tail(dir: &Path, tail: &[u8]) {
        let mut file = OpenOptions::new()
            .append(true)
            .open(journal(dir))
            .unwrap();

        file.write_all(tail).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn r1c03b_01_clean_journal() {
        let dir = TestDir::new();

        let (_, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a0,
            ),
            Ok(RecoveryOutcome::Clean),
        );

        assert!(!dir.0.join(
            "recovery-evidence.bin"
        ).exists());
    }

    #[test]
    fn r1c03b_02_recover_partial_tail() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [1; 32]).unwrap();

        append_tail(&dir.0, &[9; 17]);

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a1,
            ),
            Ok(RecoveryOutcome::PartialTailRemoved {
                bytes: 17,
            }),
        );

        assert!(CompactReplay::open(
            &dir.0, a1,
        ).is_ok());
    }

    #[test]
    fn r1c03b_03_preserve_original_evidence() {
        let dir = TestDir::new();

        let (_, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        append_tail(&dir.0, &[7; 31]);

        let original = fs::read(
            journal(&dir.0),
        ).unwrap();

        CompactReplay::recover_partial_tail(
            &dir.0, a0,
        ).unwrap();

        assert_eq!(
            fs::read(dir.0.join(
                "recovery-evidence.bin",
            )).unwrap(),
            original,
        );
    }

    #[test]
    fn r1c03b_04_replay_still_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [1; 32]).unwrap();

        append_tail(&dir.0, &[9; 5]);

        CompactReplay::recover_partial_tail(
            &dir.0, a1,
        ).unwrap();

        let reopened =
            CompactReplay::open(&dir.0, a1).unwrap();

        assert_eq!(
            reopened.record(a1, [1; 32]),
            Err(CompactError::Replay),
        );
    }

    #[test]
    fn r1c03b_05_continue_after_recovery() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [1; 32]).unwrap();

        append_tail(&dir.0, &[9; 95]);

        CompactReplay::recover_partial_tail(
            &dir.0, a1,
        ).unwrap();

        let a2 = store.record(a1, [2; 32]).unwrap();

        assert_eq!(a2.generation, 2);

        assert!(store.contains(a2, &[1; 32]).unwrap());
        assert!(store.contains(a2, &[2; 32]).unwrap());
    }

    #[test]
    fn r1c03b_06_complete_extra_record_refused() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [1; 32]).unwrap();

        let before = fs::read(journal(&dir.0)).unwrap();

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a0,
            ),
            Err(CompactError::UncertainCommit),
        );

        assert_eq!(
            fs::read(journal(&dir.0)).unwrap(),
            before,
        );

        assert!(CompactReplay::open(
            &dir.0, a1,
        ).is_ok());
    }

    #[test]
    fn r1c03b_07_missing_trusted_record_refused() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [1; 32]).unwrap();

        let file = OpenOptions::new()
            .write(true)
            .open(journal(&dir.0))
            .unwrap();

        file.set_len(
            (HEADER_SIZE + RECORD_SIZE - 1) as u64,
        ).unwrap();

        drop(file);

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a1,
            ),
            Err(CompactError::AnchorMismatch),
        );
    }

    #[test]
    fn r1c03b_08_corrupt_prefix_refused() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [1; 32]).unwrap();

        append_tail(&dir.0, &[9; 17]);

        let path = journal(&dir.0);

        let mut bytes = fs::read(&path).unwrap();

        bytes[HEADER_SIZE] ^= 1;

        fs::write(&path, &bytes).unwrap();

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a1,
            ),
            Err(CompactError::Corrupt),
        );

        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn r1c03b_09_wrong_anchor_refused() {
        let dir = TestDir::new();

        let (_, mut a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        append_tail(&dir.0, &[9; 17]);

        a0.digest[0] ^= 1;

        let before = fs::read(journal(&dir.0)).unwrap();

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a0,
            ),
            Err(CompactError::AnchorMismatch),
        );

        assert_eq!(
            fs::read(journal(&dir.0)).unwrap(),
            before,
        );
    }

    #[test]
    fn r1c03b_10_active_lock_refused() {
        let dir = TestDir::new();

        let (_, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        append_tail(&dir.0, &[9; 17]);

        let lock = Lock::acquire(&dir.0).unwrap();

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a0,
            ),
            Err(CompactError::Busy),
        );

        assert!(dir.0.join("writer.lock").exists());

        drop(lock);
    }

    #[test]
    fn r1c03b_11_evidence_not_overwritten() {
        let dir = TestDir::new();

        let (_, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        append_tail(&dir.0, &[9; 17]);

        let evidence = dir.0.join(
            "recovery-evidence.bin",
        );

        fs::write(&evidence, b"previous evidence")
            .unwrap();

        let before = fs::read(journal(&dir.0)).unwrap();

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a0,
            ),
            Err(CompactError::UncertainCommit),
        );

        assert_eq!(
            fs::read(evidence).unwrap(),
            b"previous evidence",
        );

        assert_eq!(
            fs::read(journal(&dir.0)).unwrap(),
            before,
        );
    }

    #[test]
    fn r1c03b_12_missing_journal_refused() {
        let dir = TestDir::new();

        let (_, a0) =
            CompactReplay::create(&dir.0, 8).unwrap();

        fs::remove_file(journal(&dir.0)).unwrap();

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a0,
            ),
            Err(CompactError::Missing),
        );
    }

    #[test]
    fn r1c03b_13_all_partial_lengths() {
        for length in 1..RECORD_SIZE {
            let dir = TestDir::new();

            let (_, a0) =
                CompactReplay::create(
                    &dir.0, 8,
                ).unwrap();

            append_tail(
                &dir.0,
                &vec![7; length],
            );

            assert_eq!(
                CompactReplay::recover_partial_tail(
                    &dir.0, a0,
                ),
                Ok(
                    RecoveryOutcome::PartialTailRemoved {
                        bytes: length,
                    }
                ),
            );

            assert!(CompactReplay::open(
                &dir.0, a0,
            ).is_ok());
        }
    }

    #[test]
    fn r1c03b_14_recovery_at_capacity_refused() {
        let dir = TestDir::new();

        let (store, a0) =
            CompactReplay::create(&dir.0, 1).unwrap();

        let a1 = store.record(a0, [1; 32]).unwrap();

        append_tail(&dir.0, &[9; 17]);

        assert_eq!(
            CompactReplay::recover_partial_tail(
                &dir.0, a1,
            ),
            Err(CompactError::Corrupt),
        );
    }
}