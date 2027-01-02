use super::*;
use std::io::{Read, Write};

const LOCK_NAME: &str = "novbit-secure.lock";
const MAGIC: &[u8] = b"NOVBIT-SECURE-COMMIT-V1";
const COMMIT_PREFIX: &str = "novbit-commit-";
const COMMIT_SUFFIX: &str = ".ref";
const MARKER_SIZE: usize = 8 + 8 + 32 + 16 + 32 + 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SecureReference {
    pub generation: GenerationReference,
    pub archive_hash: Id,
}

pub(crate) struct SecureRecovery {
    pub reference: SecureReference,
    pub chain: ActiveChain,
}

pub(crate) struct SecureReorganization {
    pub reorganization: Reorganization,
    pub reference: SecureReference,
}

pub(crate) struct SecureStore {
    store: ConsensusStore,
    _lock: fs::File,
}

fn regular_file(path: &Path) -> Result<(), &'static str> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "secure file missing")?;

    if !metadata.is_file()
        || metadata.file_type().is_symlink()
    {
        return Err("invalid secure file");
    }

    Ok(())
}

fn read_limited(
    path: &Path,
    limit: usize,
) -> Result<Vec<u8>, &'static str> {
    regular_file(path)?;

    let file = fs::File::open(path)
        .map_err(|_| "secure file open failure")?;

    let mut bytes = Vec::new();

    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "secure file read failure")?;

    if bytes.len() > limit {
        return Err("secure file too large");
    }

    Ok(bytes)
}

fn commit_name(generation: u64) -> String {
    format!(
        "{}{:020}{}",
        COMMIT_PREFIX,
        generation,
        COMMIT_SUFFIX
    )
}

fn parse_commit(name: &str) -> Option<u64> {
    let value = name
        .strip_prefix(COMMIT_PREFIX)?
        .strip_suffix(COMMIT_SUFFIX)?;

    let generation = value.parse::<u64>().ok()?;

    if generation == 0
        || commit_name(generation) != name
    {
        return None;
    }

    Some(generation)
}

fn encode_reference(
    value: SecureReference,
) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();

    bytes.extend_from_slice(
        &value.generation.generation.to_le_bytes()
    );

    bytes.extend_from_slice(
        &value.generation.consensus.height.to_le_bytes()
    );

    bytes.extend_from_slice(
        &value.generation.consensus.tip
    );

    bytes.extend_from_slice(
        &value.generation.consensus.total_work.to_le_bytes()
    );

    bytes.extend_from_slice(&value.archive_hash);

    let checksum = digest(&bytes);

    bytes.extend_from_slice(&checksum);

    bytes
}

fn decode_reference(
    bytes: &[u8],
) -> Result<SecureReference, &'static str> {
    if bytes.len() != MAGIC.len() + MARKER_SIZE {
        return Err("invalid commit size");
    }

    let end = bytes.len() - 32;

    if digest(&bytes[..end]).as_slice() != &bytes[end..] {
        return Err("commit checksum mismatch");
    }

    let mut reader = Reader::new(&bytes[..end]);

    if reader.take(MAGIC.len())? != MAGIC {
        return Err("invalid commit format");
    }

    let generation = reader.u64()?;
    let height = reader.u64()?;
    let tip = reader.id()?;
    let total_work = reader.u128()?;
    let archive_hash = reader.id()?;

    if generation == 0 || !reader.finished() {
        return Err("invalid commit reference");
    }

    Ok(SecureReference {
        generation: GenerationReference {
            generation,
            consensus: TrustedReference {
                height,
                tip,
                total_work,
            },
        },
        archive_hash,
    })
}

// Publish a fully written file without replacing an
// existing destination. Both paths use the same directory.
// Hard-link support is required.
fn publish_new(
    destination: &Path,
    bytes: &[u8],
) -> Result<(), &'static str> {
    let directory = destination.parent()
        .ok_or("missing publication directory")?;

    let mut temporary = None;

    for _ in 0..32 {
        let nonce: u128 = rand::random();

        let path = directory.join(
            format!(".novbit-stage-{:032x}.tmp", nonce)
        );

        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                temporary = Some((path, file));
                break;
            }
            Err(error)
                if error.kind()
                    == std::io::ErrorKind::AlreadyExists =>
            {
                continue;
            }
            Err(_) => {
                return Err("cannot create staging file");
            }
        }
    }

    let (path, mut file) = temporary
        .ok_or("staging name exhausted")?;

    let written = file.write_all(bytes)
        .and_then(|_| file.sync_all());

    drop(file);

    if written.is_err() {
        let _ = fs::remove_file(&path);
        return Err("staging synchronization failure");
    }

    let published = fs::hard_link(
        &path,
        destination,
    );

    let _ = fs::remove_file(&path);

    published.map_err(|_| "atomic publication failure")
}

impl SecureStore {
    // All secure writers must use this lock.
    // Keep the lock file permanently; the OS releases
    // the file lock when the handle is closed.
    pub(crate) fn open(
        directory: &Path,
        anchor: ArchiveAnchor,
    ) -> Result<Self, &'static str> {
        let store = ConsensusStore::open(
            directory,
            anchor,
        )?;

        let path = store.directory.join(LOCK_NAME);

        if path.exists() {
            regular_file(&path)?;
        }

        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|_| "cannot open secure lock")?;

        lock.try_lock()
            .map_err(|_| "secure store already locked")?;

        Ok(Self {
            store,
            _lock: lock,
        })
    }

    fn commit_path(&self, generation: u64) -> PathBuf {
        self.store.directory.join(
            commit_name(generation)
        )
    }

    fn commits(&self) -> Result<Vec<u64>, &'static str> {
        let mut values = Vec::new();

        for entry in fs::read_dir(&self.store.directory)
            .map_err(|_| "cannot enumerate secure commits")?
        {
            let entry = entry
                .map_err(|_| "invalid commit entry")?;

            let name = entry.file_name();

            if let Some(name) = name.to_str() {
                if let Some(generation) = parse_commit(name) {
                    values.push(generation);

                    if values.len() > MAX_GENERATIONS {
                        return Err("too many secure commits");
                    }
                }
            }
        }

        values.sort_unstable();

        Ok(values)
    }

    fn load_commit(
        &self,
        generation: u64,
        now: u64,
    ) -> Result<SecureRecovery, &'static str> {
        let marker = read_limited(
            &self.commit_path(generation),
            MAGIC.len() + MARKER_SIZE,
        )?;

        let trusted = decode_reference(&marker)?;

        if trusted.generation.generation != generation {
            return Err("commit filename mismatch");
        }

        let archive = read_limited(
            &self.store.generation_path(generation)?,
            MAX_ARCHIVE_BYTES,
        )?;

        if digest(&archive) != trusted.archive_hash {
            return Err("committed archive hash mismatch");
        }

        let chain = decode_checked(
            &archive,
            self.store.anchor,
            trusted.generation.consensus,
            now,
        )?;

        Ok(SecureRecovery {
            reference: trusted,
            chain,
        })
    }

    // Only published commits are eligible for recovery.
    // Never silently fall back from a corrupt latest commit.
    pub(crate) fn recover(
        &self,
        now: u64,
    ) -> Result<Option<SecureRecovery>, &'static str> {
        let commits = self.commits()?;

        match commits.last().copied() {
            Some(generation) => {
                Ok(Some(self.load_commit(generation, now)?))
            }
            None => Ok(None),
        }
    }

    // The supplied reference must be independently trusted.
    // A reference stored only beside the archives is not
    // sufficient against malicious filesystem rollback.
    pub(crate) fn recover_checked(
        &self,
        trusted: SecureReference,
        now: u64,
    ) -> Result<SecureRecovery, &'static str> {
        let recovered = self.recover(now)?
            .ok_or("trusted secure commit missing")?;

        if recovered.reference != trusted {
            return Err("secure trusted reference mismatch");
        }

        Ok(recovered)
    }

    pub(crate) fn persist(
        &mut self,
        chain: &ActiveChain,
        now: u64,
    ) -> Result<SecureReference, &'static str> {
        let archive = encode(
            chain,
            self.store.anchor,
            now,
        )?;

        let current = self.recover(now)?;

        if let Some(current) = &current {
            let candidate = reference(chain);
            let existing = current.reference
                .generation.consensus;

            if candidate == existing {
                if digest(&archive)
                    != current.reference.archive_hash
                {
                    return Err("identical consensus archive mismatch");
                }

                return Ok(current.reference);
            }

            if !preferred(candidate, existing) {
                return Err("inferior secure consensus");
            }
        }

        let generations = self.store.generations()?;
        let commits = self.commits()?;

        // Never silently adopt an existing legacy store.
        // Initial migration requires a separate procedure.
        if current.is_none() && !generations.is_empty() {
            return Err("uncommitted or legacy store requires review");
        }

        if generations.len() >= MAX_GENERATIONS
            || commits.len() >= MAX_GENERATIONS
        {
            return Err("secure generation limit reached");
        }

        let generation = generations.last()
            .copied()
            .unwrap_or(0)
            .max(commits.last().copied().unwrap_or(0))
            .checked_add(1)
            .ok_or("secure generation overflow")?;

        let value = SecureReference {
            generation: GenerationReference {
                generation,
                consensus: reference(chain),
            },
            archive_hash: digest(&archive),
        };

        let archive_path =
            self.store.generation_path(generation)?;

        publish_new(&archive_path, &archive)?;

        let restored_bytes = read_limited(
            &archive_path,
            MAX_ARCHIVE_BYTES,
        )?;

        if digest(&restored_bytes) != value.archive_hash {
            return Err("secure archive readback mismatch");
        }

        let restored = decode_checked(
            &restored_bytes,
            self.store.anchor,
            value.generation.consensus,
            now,
        )?;

        if restored.active != chain.active
            || block_ids(&restored.blocks)?
                != block_ids(&chain.blocks)?
        {
            return Err("secure consensus readback mismatch");
        }

        // Synchronize the archive directory before commit
        // on supported Unix systems.
        #[cfg(unix)]
        fs::File::open(&self.store.directory)
            .and_then(|file| file.sync_all())
            .map_err(|_| "archive directory sync failure")?;

        // The commit marker is the publication boundary.
        // No fallible verification follows publication.
        publish_new(
            &self.commit_path(generation),
            &encode_reference(value),
        )?;

        // Best effort after publication. This does not
        // establish guaranteed power-loss durability.
        #[cfg(unix)]
        {
            let _ = fs::File::open(&self.store.directory)
                .and_then(|file| file.sync_all());
        }

        Ok(value)
    }

    pub(crate) fn consider_and_save(
        &mut self,
        active: &mut ActiveChain,
        challenger: &[MinedBlock],
        now: u64,
    ) -> Result<SecureReorganization, &'static str> {
        encode(active, self.store.anchor, now)?;

        let current = self.recover(now)?
            .ok_or("initial secure consensus missing")?;

        if current.reference.generation.consensus
            != reference(active)
            || current.chain.active != active.active
            || block_ids(&current.chain.blocks)?
                != block_ids(&active.blocks)?
        {
            return Err("stale secure active consensus");
        }

        let mut replacement = active.clone();

        let reorganization =
            replacement.consider(challenger, now)?;

        let value = if reorganization.changed {
            let value = self.persist(
                &replacement,
                now,
            )?;

            *active = replacement;

            value
        } else {
            current.reference
        };

        Ok(SecureReorganization {
            reorganization,
            reference: value,
        })
    }
}


#[cfg(test)]
mod secure_store_tests {
    use super::*;
    use crate::quantum_mining::mining_header;
    use crate::quantum_pow::{search, MAX_ATTEMPTS};
    use crate::quantum_money::UNIT;
    use std::sync::atomic::{
        AtomicBool, AtomicU64, Ordering
    };

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const MINER: Id = [8; 32];
    const START: u64 = 100_000;
    const NOW: u64 = 1_000_000;

    static TEMP_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            loop {
                let id = TEMP_ID.fetch_add(
                    1, Ordering::Relaxed
                );

                let path = std::env::temp_dir().join(
                    format!(
                        "novbit-secure-7i-{}-{}",
                        std::process::id(), id
                    )
                );

                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error)
                        if error.kind()
                            == std::io::ErrorKind::AlreadyExists =>
                    {
                        continue;
                    }
                    Err(error) => {
                        panic!("temporary directory: {}", error)
                    }
                }
            }
        }

        fn open(&self) -> SecureStore {
            SecureStore::open(
                &self.0, anchor()
            ).unwrap()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn anchor() -> ArchiveAnchor {
        ArchiveAnchor {
            chain_id: CHAIN,
            checkpoint: CHECKPOINT,
            timestamp: START,
        }
    }

    fn fresh() -> ActiveChain {
        ActiveChain::experimental(
            CHAIN, CHECKPOINT, START
        ).unwrap()
    }

    fn branch(count: u64) -> Vec<MinedBlock> {
        let mut state = fresh().selector.anchor;
        let mut blocks = Vec::new();

        for height in 1..=count {
            let time = START + height * 600;

            let (block, coinbase) = state.build(
                MINER, vec![], time
            ).unwrap();

            let header = mining_header(
                &block,
                &MINER,
                coinbase,
                state.next_bits()
            ).unwrap();

            let work = search(
                &header,
                MAX_ATTEMPTS,
                &AtomicBool::new(false)
            ).unwrap().unwrap();

            state.apply(
                &block,
                MINER,
                coinbase,
                &work,
                NOW
            ).unwrap();

            blocks.push(MinedBlock {
                block,
                miner: MINER,
                coinbase,
                work,
            });
        }

        blocks
    }

    fn chain(count: u64) -> ActiveChain {
        let mut active = fresh();

        active.consider(
            &branch(count), NOW
        ).unwrap();

        active
    }

    fn two_generations(
        store: &mut SecureStore
    ) -> (SecureReference, SecureReference) {
        let first = store.persist(
            &chain(1), NOW
        ).unwrap();

        let second = store.persist(
            &chain(2), NOW
        ).unwrap();

        (first, second)
    }

    #[test]
    fn secure7i_01_empty_store() {
        let temp = TempDir::new();
        let store = temp.open();

        assert!(store.recover(NOW).unwrap().is_none());
        assert!(temp.0.join(LOCK_NAME).is_file());
    }

    #[test]
    fn secure7i_02_exclusive_lock() {
        let temp = TempDir::new();
        let _first = temp.open();

        assert!(SecureStore::open(
            &temp.0, anchor()
        ).is_err());
    }

    #[test]
    fn secure7i_03_lock_release() {
        let temp = TempDir::new();

        let first = temp.open();
        drop(first);

        assert!(SecureStore::open(
            &temp.0, anchor()
        ).is_ok());
    }

    #[test]
    fn secure7i_04_thread_contention() {
        let temp = TempDir::new();
        let _first = temp.open();

        let path = temp.0.clone();

        let rejected = std::thread::spawn(move || {
            SecureStore::open(
                &path, anchor()
            ).is_err()
        }).join().unwrap();

        assert!(rejected);
    }

    #[test]
    fn secure7i_05_reopen_store() {
        let temp = TempDir::new();

        let expected = {
            let mut store = temp.open();
            store.persist(&chain(1), NOW).unwrap()
        };

        let store = temp.open();

        let recovered = store.recover_checked(
            expected, NOW
        ).unwrap();

        assert_eq!(recovered.chain.height(), 1);
    }

    #[test]
    fn secure7i_06_publish_complete() {
        let temp = TempDir::new();
        let path = temp.0.join("publication.bin");

        let bytes = vec![37u8; 8192];

        publish_new(&path, &bytes).unwrap();

        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn secure7i_07_no_overwrite() {
        let temp = TempDir::new();
        let path = temp.0.join("immutable.bin");

        publish_new(&path, b"original").unwrap();

        assert!(publish_new(
            &path, b"replacement"
        ).is_err());

        assert_eq!(
            fs::read(path).unwrap(),
            b"original"
        );
    }

    #[test]
    fn secure7i_08_initial_commit() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let value = store.persist(
            &fresh(), NOW
        ).unwrap();

        assert_eq!(value.generation.generation, 1);

        assert!(store.commit_path(1).is_file());

        assert!(store.store.generation_path(
            1
        ).unwrap().is_file());

        assert_eq!(
            store.recover(NOW).unwrap()
                .unwrap().reference,
            value
        );
    }

    #[test]
    fn secure7i_09_idempotent() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let active = chain(2);

        let first = store.persist(
            &active, NOW
        ).unwrap();

        let second = store.persist(
            &active, NOW
        ).unwrap();

        assert_eq!(first, second);
        assert_eq!(store.commits().unwrap(), vec![1]);
        assert_eq!(
            store.store.generations().unwrap(),
            vec![1]
        );
    }

    #[test]
    fn secure7i_10_old_files_unchanged() {
        let temp = TempDir::new();
        let mut store = temp.open();

        store.persist(&chain(1), NOW).unwrap();

        let archive = store.store.generation_path(
            1
        ).unwrap();

        let marker = store.commit_path(1);

        let old_archive = fs::read(&archive).unwrap();
        let old_marker = fs::read(&marker).unwrap();

        store.persist(&chain(2), NOW).unwrap();

        assert_eq!(
            fs::read(archive).unwrap(), old_archive
        );

        assert_eq!(
            fs::read(marker).unwrap(), old_marker
        );

        assert_eq!(
            store.commits().unwrap(), vec![1, 2]
        );
    }

    #[test]
    fn secure7i_11_reference_roundtrip() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let value = store.persist(
            &chain(1), NOW
        ).unwrap();

        let bytes = encode_reference(value);

        assert_eq!(
            decode_reference(&bytes).unwrap(),
            value
        );
    }

    #[test]
    fn secure7i_12_truncated_reference() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let value = store.persist(
            &fresh(), NOW
        ).unwrap();

        let mut bytes = encode_reference(value);
        bytes.pop();

        assert!(decode_reference(&bytes).is_err());
    }

    #[test]
    fn secure7i_13_corrupted_reference() {
        let temp = TempDir::new();
        let mut store = temp.open();

        store.persist(&fresh(), NOW).unwrap();

        let path = store.commit_path(1);
        let mut bytes = fs::read(&path).unwrap();

        bytes[MAGIC.len()] ^= 1;

        fs::write(path, bytes).unwrap();

        assert!(store.recover(NOW).is_err());
    }

    #[test]
    fn secure7i_14_corrupted_archive() {
        let temp = TempDir::new();
        let mut store = temp.open();

        store.persist(&chain(1), NOW).unwrap();

        let path = store.store.generation_path(
            1
        ).unwrap();

        let mut bytes = fs::read(&path).unwrap();

        bytes[0] ^= 1;

        fs::write(path, bytes).unwrap();

        assert!(store.recover(NOW).is_err());
    }

    #[test]
    fn secure7i_15_missing_archive() {
        let temp = TempDir::new();
        let mut store = temp.open();

        store.persist(&chain(1), NOW).unwrap();

        fs::remove_file(
            store.store.generation_path(1).unwrap()
        ).unwrap();

        assert!(store.recover(NOW).is_err());
    }

    #[test]
    fn secure7i_16_trusted_reference() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let trusted = store.persist(
            &chain(2), NOW
        ).unwrap();

        let restored = store.recover_checked(
            trusted, NOW
        ).unwrap();

        assert_eq!(restored.reference, trusted);
        assert_eq!(restored.chain.height(), 2);
    }

    #[test]
    fn secure7i_17_wrong_archive_hash() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let mut trusted = store.persist(
            &chain(1), NOW
        ).unwrap();

        trusted.archive_hash[0] ^= 1;

        assert!(store.recover_checked(
            trusted, NOW
        ).is_err());
    }

    #[test]
    fn secure7i_18_wrong_trusted_work() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let mut trusted = store.persist(
            &chain(1), NOW
        ).unwrap();

        trusted.generation.consensus.total_work += 1;

        assert!(store.recover_checked(
            trusted, NOW
        ).is_err());
    }

    #[test]
    fn secure7i_19_deleted_latest_commit() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let (first, latest) = two_generations(
            &mut store
        );

        fs::remove_file(
            store.commit_path(2)
        ).unwrap();

        // Without an external reference, deletion
        // of the latest marker is not detectable.
        assert_eq!(
            store.recover(NOW).unwrap()
                .unwrap().reference,
            first
        );

        assert!(store.recover_checked(
            latest, NOW
        ).is_err());
    }

    #[test]
    fn secure7i_20_old_reference_rejected() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let (old, latest) = two_generations(
            &mut store
        );

        assert!(store.recover_checked(
            old, NOW
        ).is_err());

        assert!(store.recover_checked(
            latest, NOW
        ).is_ok());
    }

    #[test]
    fn secure7i_21_abandoned_staging_file() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let trusted = store.persist(
            &chain(1), NOW
        ).unwrap();

        fs::write(
            temp.0.join(".novbit-stage-abandoned.tmp"),
            b"partial"
        ).unwrap();

        assert_eq!(
            store.recover(NOW).unwrap()
                .unwrap().reference,
            trusted
        );
    }

    #[test]
    fn secure7i_22_uncommitted_archive() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let trusted = store.persist(
            &chain(1), NOW
        ).unwrap();

        let bytes = encode(
            &chain(2), anchor(), NOW
        ).unwrap();

        publish_new(
            &store.store.generation_path(2).unwrap(),
            &bytes
        ).unwrap();

        assert_eq!(
            store.recover(NOW).unwrap()
                .unwrap().reference,
            trusted
        );
    }

    #[test]
    fn secure7i_23_interrupted_first_commit() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let bytes = encode(
            &chain(1), anchor(), NOW
        ).unwrap();

        publish_new(
            &store.store.generation_path(1).unwrap(),
            &bytes
        ).unwrap();

        assert!(store.recover(NOW).unwrap().is_none());

        // Initial orphan requires explicit review.
        assert!(store.persist(
            &chain(2), NOW
        ).is_err());
    }

    #[test]
    fn secure7i_24_no_silent_fallback() {
        let temp = TempDir::new();
        let mut store = temp.open();

        two_generations(&mut store);

        fs::write(
            store.commit_path(2),
            b"corrupted"
        ).unwrap();

        assert!(store.recover(NOW).is_err());

        assert!(store.persist(
            &chain(3), NOW
        ).is_err());
    }

    #[test]
    fn secure7i_25_skip_orphan_generation() {
        let temp = TempDir::new();
        let mut store = temp.open();

        store.persist(&chain(1), NOW).unwrap();

        let orphan = store.store.generation_path(
            2
        ).unwrap();

        fs::write(&orphan, b"partial").unwrap();

        let latest = store.persist(
            &chain(2), NOW
        ).unwrap();

        assert_eq!(latest.generation.generation, 3);

        assert_eq!(
            fs::read(orphan).unwrap(),
            b"partial"
        );

        assert_eq!(
            store.commits().unwrap(),
            vec![1, 3]
        );
    }

    #[test]
    fn secure7i_26_consensus_extension() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let mut active = fresh();

        store.persist(&active, NOW).unwrap();

        let result = store.consider_and_save(
            &mut active,
            &branch(2),
            NOW
        ).unwrap();

        assert!(result.reorganization.changed);
        assert_eq!(active.height(), 2);

        let restored = store.recover_checked(
            result.reference, NOW
        ).unwrap();

        assert_eq!(
            restored.chain.active, active.active
        );
    }

    #[test]
    fn secure7i_27_inferior_consensus() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let trusted = store.persist(
            &chain(2), NOW
        ).unwrap();

        assert!(store.persist(
            &chain(1), NOW
        ).is_err());

        assert_eq!(
            store.recover(NOW).unwrap()
                .unwrap().reference,
            trusted
        );
    }

    #[test]
    fn secure7i_28_stale_memory() {
        let temp = TempDir::new();
        let mut store = temp.open();

        store.persist(&chain(2), NOW).unwrap();

        let mut stale = chain(1);
        let before = reference(&stale);

        assert!(store.consider_and_save(
            &mut stale,
            &branch(3),
            NOW
        ).is_err());

        assert_eq!(reference(&stale), before);
    }

    #[test]
    fn secure7i_29_monetary_conservation() {
        let temp = TempDir::new();
        let mut store = temp.open();

        let active = chain(101);

        let trusted = store.persist(
            &active, NOW
        ).unwrap();

        let restored = store.recover_checked(
            trusted, NOW
        ).unwrap().chain;

        assert!(restored.invariant());

        assert_eq!(
            restored.issued(), 5050 * UNIT
        );

        assert_eq!(
            restored.balance(&MINER),
            5050 * UNIT
        );

        assert_eq!(
            restored.available(&MINER).unwrap(),
            50 * UNIT
        );
    }

    #[test]
    fn secure7i_30_continue_after_restart() {
        let temp = TempDir::new();

        let trusted = {
            let mut store = temp.open();

            store.persist(
                &chain(2), NOW
            ).unwrap()
        };

        let mut store = temp.open();

        let mut active = store.recover_checked(
            trusted, NOW
        ).unwrap().chain;

        let result = store.consider_and_save(
            &mut active,
            &branch(3),
            NOW
        ).unwrap();

        assert!(result.reorganization.changed);
        assert_eq!(active.height(), 3);

        assert_eq!(
            result.reference.generation.generation,
            2
        );

        assert_eq!(active.issued(), 150 * UNIT);

        drop(store);

        let reopened = temp.open();

        let restored = reopened.recover_checked(
            result.reference, NOW
        ).unwrap();

        assert_eq!(
            restored.chain.active, active.active
        );
    }
}
