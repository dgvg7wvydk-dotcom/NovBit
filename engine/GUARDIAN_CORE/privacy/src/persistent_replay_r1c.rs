use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"NOVBRPL1";
const DOMAIN: &[u8] = b"NOVBIT/PERSISTENT-REPLAY/V1";
const KEY_DOMAIN: &[u8] = b"NOVBIT/REPLAY-KEY/V1";

const HEADER: usize = 8 + 4 + 8 + 32;
const DIGEST_SIZE: usize = 32;

pub const MAX_ENTRIES: usize = 65_536;

pub type ReplayId = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    pub generation: u64,
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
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

#[derive(Debug)]
struct State {
    capacity: usize,
    generation: u64,
    previous: [u8; 32],
    entries: BTreeSet<ReplayId>,
}

pub fn replay_id(
    network: &[u8; 32],
    recipient: &[u8; 48],
    sender: &[u8; 32],
    transaction: &[u8; 32],
    message: &[u8; 32],
) -> ReplayId {
    let mut hash = Sha256::new();

    hash.update(KEY_DOMAIN);
    hash.update(network);
    hash.update(recipient);
    hash.update(sender);
    hash.update(transaction);
    hash.update(message);

    hash.finalize().into()
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();

    hash.update(DOMAIN);
    hash.update(bytes);

    hash.finalize().into()
}

fn encode(state: &State) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(
        HEADER + state.entries.len() * 32 + DIGEST_SIZE,
    );

    bytes.extend_from_slice(MAGIC);

    bytes.extend_from_slice(
        &(state.capacity as u32).to_be_bytes(),
    );

    bytes.extend_from_slice(
        &state.generation.to_be_bytes(),
    );

    bytes.extend_from_slice(&state.previous);

    for id in &state.entries {
        bytes.extend_from_slice(id);
    }

    let checksum = digest(&bytes);

    bytes.extend_from_slice(&checksum);

    bytes
}

fn decode(bytes: &[u8]) -> Result<State, ReplayError> {
    let maximum = HEADER + MAX_ENTRIES * 32 + DIGEST_SIZE;

    if bytes.len() < HEADER + DIGEST_SIZE
        || bytes.len() > maximum
        || &bytes[..8] != MAGIC
    {
        return Err(ReplayError::Corrupt);
    }

    let end = bytes.len() - DIGEST_SIZE;

    if digest(&bytes[..end]).as_slice() != &bytes[end..] {
        return Err(ReplayError::Corrupt);
    }

    let capacity = u32::from_be_bytes(
        bytes[8..12].try_into()
            .map_err(|_| ReplayError::Corrupt)?,
    ) as usize;

    let generation = u64::from_be_bytes(
        bytes[12..20].try_into()
            .map_err(|_| ReplayError::Corrupt)?,
    );

    let previous: [u8; 32] = bytes[20..52]
        .try_into()
        .map_err(|_| ReplayError::Corrupt)?;

    let body = &bytes[HEADER..end];

    if capacity == 0
        || capacity > MAX_ENTRIES
        || body.len() % 32 != 0
        || body.len() / 32 > capacity
        || generation != (body.len() / 32) as u64
        || (generation == 0 && previous != [0; 32])
    {
        return Err(ReplayError::Corrupt);
    }

    let mut entries = BTreeSet::new();

    let mut last: Option<ReplayId> = None;

    for chunk in body.chunks_exact(32) {
        let id: ReplayId = chunk
            .try_into()
            .map_err(|_| ReplayError::Corrupt)?;

        if id == [0; 32]
            || last.is_some_and(|old| old >= id)
            || !entries.insert(id)
        {
            return Err(ReplayError::Corrupt);
        }

        last = Some(id);
    }

    Ok(State {
        capacity,
        generation,
        previous,
        entries,
    })
}

fn anchor(state: &State) -> Anchor {
    let bytes = encode(state);

    Anchor {
        generation: state.generation,
        digest: digest(&bytes[..bytes.len() - DIGEST_SIZE]),
    }
}

fn snapshot(dir: &Path, generation: u64) -> PathBuf {
    dir.join(format!("state-{generation:020}.bin"))
}

struct WriteLock {
    path: PathBuf,
    file: Option<File>,
}

impl WriteLock {
    fn acquire(dir: &Path) -> Result<Self, ReplayError> {
        let path = dir.join("writer.lock");

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    ReplayError::Busy
                } else {
                    ReplayError::Io
                }
            })?;

        Ok(Self {
            path,
            file: Some(file),
        })
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        drop(self.file.take());

        let _ = fs::remove_file(&self.path);
    }
}

fn read_state(path: &Path) -> Result<State, ReplayError> {
    let file = File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ReplayError::Missing
        } else {
            ReplayError::Io
        }
    })?;

    let maximum = HEADER + MAX_ENTRIES * 32 + DIGEST_SIZE;

    let mut bytes = Vec::new();

    file.take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ReplayError::Io)?;

    decode(&bytes)
}

fn publish(dir: &Path, state: &State) -> Result<(), ReplayError> {
    let target = snapshot(dir, state.generation);

    let temporary = dir.join("pending.bin");

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                ReplayError::UncertainCommit
            } else {
                ReplayError::Io
            }
        })?;

    let bytes = encode(state);

    file.write_all(&bytes)
        .map_err(|_| ReplayError::UncertainCommit)?;

    file.sync_all()
        .map_err(|_| ReplayError::UncertainCommit)?;

    drop(file);

    fs::hard_link(&temporary, &target)
        .map_err(|_| ReplayError::UncertainCommit)?;

    fs::remove_file(&temporary)
        .map_err(|_| ReplayError::UncertainCommit)?;

    #[cfg(unix)]
    {
        File::open(dir)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| ReplayError::UncertainCommit)?;
    }

    Ok(())
}

fn latest(dir: &Path) -> Result<State, ReplayError> {
    if dir.join("pending.bin").exists() {
        return Err(ReplayError::UncertainCommit);
    }

    let mut generations = BTreeSet::new();

    for entry in fs::read_dir(dir).map_err(|_| ReplayError::Io)? {
        let entry = entry.map_err(|_| ReplayError::Io)?;

        let name = entry.file_name();

        let name = name.to_str().ok_or(ReplayError::Corrupt)?;

        if name == "writer.lock" {
            continue;
        }

        let number = name
            .strip_prefix("state-")
            .and_then(|name| name.strip_suffix(".bin"))
            .ok_or(ReplayError::Corrupt)?;

        if number.len() != 20 {
            return Err(ReplayError::Corrupt);
        }

        let generation: u64 = number
            .parse()
            .map_err(|_| ReplayError::Corrupt)?;

        if name != format!("state-{generation:020}.bin")
            || generation > MAX_ENTRIES as u64
            || !entry.file_type()
                .map_err(|_| ReplayError::Io)?
                .is_file()
            || !generations.insert(generation)
        {
            return Err(ReplayError::Corrupt);
        }
    }

    let highest = *generations
        .last()
        .ok_or(ReplayError::Missing)?;

    if generations.len() as u64 != highest + 1 {
        return Err(ReplayError::Corrupt);
    }

    let mut current = read_state(&snapshot(dir, 0))?;

    if current.generation != 0 {
        return Err(ReplayError::Corrupt);
    }

    for generation in 1..=highest {
        let next = read_state(&snapshot(dir, generation))?;

        if next.generation != generation
            || next.capacity != current.capacity
            || next.previous != anchor(&current).digest
            || !current.entries.is_subset(&next.entries)
        {
            return Err(ReplayError::Corrupt);
        }

        current = next;
    }

    Ok(current)
}

pub struct PersistentReplay {
    directory: PathBuf,
}

impl PersistentReplay {
    pub fn create(
        directory: &Path,
        capacity: usize,
    ) -> Result<(Self, Anchor), ReplayError> {
        if capacity == 0 || capacity > MAX_ENTRIES {
            return Err(ReplayError::InvalidCapacity);
        }

        fs::create_dir(directory).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                ReplayError::Exists
            } else {
                ReplayError::Io
            }
        })?;

        let _lock = WriteLock::acquire(directory)?;

        let state = State {
            capacity,
            generation: 0,
            previous: [0; 32],
            entries: BTreeSet::new(),
        };

        publish(directory, &state)?;

        Ok((
            Self {
                directory: directory.to_path_buf(),
            },
            anchor(&state),
        ))
    }

    pub fn open(
        directory: &Path,
        expected: Anchor,
    ) -> Result<Self, ReplayError> {
        if !directory.is_dir() {
            return Err(ReplayError::Missing);
        }

        let _lock = WriteLock::acquire(directory)?;

        let state = latest(directory)?;

        if anchor(&state) != expected {
            return Err(ReplayError::AnchorMismatch);
        }

        Ok(Self {
            directory: directory.to_path_buf(),
        })
    }

    pub fn contains(
        &self,
        expected: Anchor,
        id: &ReplayId,
    ) -> Result<bool, ReplayError> {
        let _lock = WriteLock::acquire(&self.directory)?;

        let state = latest(&self.directory)?;

        if anchor(&state) != expected {
            return Err(ReplayError::AnchorMismatch);
        }

        Ok(state.entries.contains(id))
    }

    // Only call after successful authentication.
    // The returned anchor must be retained independently.
    // This function does not authorize or settle a payment.
    pub fn record(
        &self,
        expected: Anchor,
        id: ReplayId,
    ) -> Result<Anchor, ReplayError> {
        if id == [0; 32] {
            return Err(ReplayError::InvalidId);
        }

        let _lock = WriteLock::acquire(&self.directory)?;

        let mut state = latest(&self.directory)?;

        if anchor(&state) != expected {
            return Err(ReplayError::AnchorMismatch);
        }

        if state.entries.contains(&id) {
            return Err(ReplayError::Replay);
        }

        if state.entries.len() >= state.capacity {
            return Err(ReplayError::Capacity);
        }

        state.previous = expected.digest;

        state.generation = state.generation
            .checked_add(1)
            .ok_or(ReplayError::Capacity)?;

        state.entries.insert(id);

        publish(&self.directory, &state)?;

        Ok(anchor(&state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "novbit-r1c-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));

            assert!(!path.exists());

            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn r1c_01_create_and_record() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [1; 32]).unwrap();

        assert_eq!(a1.generation, 1);

        assert!(store.contains(a1, &[1; 32]).unwrap());
    }

    #[test]
    fn r1c_02_restart_recovery() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [2; 32]).unwrap();

        drop(store);

        let recovered =
            PersistentReplay::open(&dir.0, a1).unwrap();

        assert!(recovered.contains(a1, &[2; 32]).unwrap());

        assert_eq!(
            recovered.record(a1, [2; 32]),
            Err(ReplayError::Replay),
        );
    }

    #[test]
    fn r1c_03_duplicate_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [3; 32]).unwrap();

        assert_eq!(
            store.record(a1, [3; 32]),
            Err(ReplayError::Replay),
        );

        assert!(!snapshot(&dir.0, 2).exists());
    }

    #[test]
    fn r1c_04_corruption_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [4; 32]).unwrap();

        let path = snapshot(&dir.0, 1);

        let mut bytes = fs::read(&path).unwrap();

        bytes[HEADER] ^= 1;

        fs::write(&path, bytes).unwrap();

        assert!(matches!(
            PersistentReplay::open(&dir.0, a1),
            Err(ReplayError::Corrupt),
        ));
    }

    #[test]
    fn r1c_05_truncation_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [5; 32]).unwrap();

        fs::write(snapshot(&dir.0, 1), b"broken").unwrap();

        assert!(matches!(
            PersistentReplay::open(&dir.0, a1),
            Err(ReplayError::Corrupt),
        ));
    }

    #[test]
    fn r1c_06_rollback_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [6; 32]).unwrap();

        fs::remove_file(snapshot(&dir.0, 1)).unwrap();

        assert!(matches!(
            PersistentReplay::open(&dir.0, a1),
            Err(ReplayError::AnchorMismatch),
        ));
    }

    #[test]
    fn r1c_07_missing_state_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [7; 32]).unwrap();

        fs::remove_file(snapshot(&dir.0, 0)).unwrap();

        assert!(matches!(
            PersistentReplay::open(&dir.0, a1),
            Err(ReplayError::Corrupt),
        ));
    }

    #[test]
    fn r1c_08_writer_lock_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let lock = WriteLock::acquire(&dir.0).unwrap();

        assert_eq!(
            store.record(a0, [8; 32]),
            Err(ReplayError::Busy),
        );

        drop(lock);

        assert!(store.record(a0, [8; 32]).is_ok());
    }

    #[test]
    fn r1c_09_pending_commit_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        fs::write(
            dir.0.join("pending.bin"),
            b"interrupted",
        ).unwrap();

        assert_eq!(
            store.record(a0, [9; 32]),
            Err(ReplayError::UncertainCommit),
        );

        assert!(matches!(
            PersistentReplay::open(&dir.0, a0),
            Err(ReplayError::UncertainCommit),
        ));
    }

    #[test]
    fn r1c_10_capacity_enforced() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 1).unwrap();

        let a1 = store.record(a0, [10; 32]).unwrap();

        assert_eq!(
            store.record(a1, [11; 32]),
            Err(ReplayError::Capacity),
        );

        assert!(store.contains(a1, &[10; 32]).unwrap());
    }

    #[test]
    fn r1c_11_invalid_inputs_rejected() {
        let dir = TestDir::new();

        assert!(matches!(
            PersistentReplay::create(&dir.0, 0),
            Err(ReplayError::InvalidCapacity),
        ));

        assert!(matches!(
            PersistentReplay::create(&dir.0, MAX_ENTRIES + 1),
            Err(ReplayError::InvalidCapacity),
        ));

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        assert_eq!(
            store.record(a0, [0; 32]),
            Err(ReplayError::InvalidId),
        );

        assert!(matches!(
            PersistentReplay::create(&dir.0, 8),
            Err(ReplayError::Exists),
        ));
    }

    #[test]
    fn r1c_12_stale_anchor_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [12; 32]).unwrap();

        assert_eq!(
            store.record(a0, [13; 32]),
            Err(ReplayError::AnchorMismatch),
        );

        assert!(!store.contains(a1, &[13; 32]).unwrap());
    }

    #[test]
    fn r1c_13_context_separation() {
        let a = replay_id(
            &[1; 32], &[2; 48], &[3; 32],
            &[4; 32], &[5; 32],
        );

        let same = replay_id(
            &[1; 32], &[2; 48], &[3; 32],
            &[4; 32], &[5; 32],
        );

        assert_eq!(a, same);

        let variants = [
            replay_id(
                &[9; 32], &[2; 48], &[3; 32],
                &[4; 32], &[5; 32],
            ),
            replay_id(
                &[1; 32], &[9; 48], &[3; 32],
                &[4; 32], &[5; 32],
            ),
            replay_id(
                &[1; 32], &[2; 48], &[9; 32],
                &[4; 32], &[5; 32],
            ),
            replay_id(
                &[1; 32], &[2; 48], &[3; 32],
                &[9; 32], &[5; 32],
            ),
            replay_id(
                &[1; 32], &[2; 48], &[3; 32],
                &[4; 32], &[9; 32],
            ),
        ];

        for variant in variants {
            assert_ne!(a, variant);
        }
    }

    #[test]
    fn r1c_14_history_chain_verified() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [14; 32]).unwrap();

        let a2 = store.record(a1, [15; 32]).unwrap();

        let path = snapshot(&dir.0, 1);

        let mut state = read_state(&path).unwrap();

        state.entries.clear();

        state.entries.insert([99; 32]);

        // Recompute the local checksum deliberately.
        fs::write(&path, encode(&state)).unwrap();

        assert!(matches!(
            PersistentReplay::open(&dir.0, a2),
            Err(ReplayError::Corrupt),
        ));
    }

    #[test]
    fn r1c_15_concurrent_writers() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let other =
            PersistentReplay::open(&dir.0, a0).unwrap();

        let barrier = std::sync::Barrier::new(2);

        let (first, second) = std::thread::scope(|scope| {
            let left = scope.spawn(|| {
                barrier.wait();
                store.record(a0, [16; 32])
            });

            let right = scope.spawn(|| {
                barrier.wait();
                other.record(a0, [17; 32])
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
            ReplayError::Busy |
            ReplayError::AnchorMismatch
        ));

        assert_eq!(winner.generation, 1);

        assert!(
            PersistentReplay::open(&dir.0, winner).is_ok()
        );
    }

    #[test]
    fn r1c_16_forged_checksum_anchor_rejected() {
        let dir = TestDir::new();

        let (store, a0) =
            PersistentReplay::create(&dir.0, 8).unwrap();

        let a1 = store.record(a0, [18; 32]).unwrap();

        let path = snapshot(&dir.0, 1);

        let mut state = read_state(&path).unwrap();

        state.entries.clear();

        state.entries.insert([19; 32]);

        fs::write(&path, encode(&state)).unwrap();

        assert!(matches!(
            PersistentReplay::open(&dir.0, a1),
            Err(ReplayError::AnchorMismatch),
        ));
    }
}