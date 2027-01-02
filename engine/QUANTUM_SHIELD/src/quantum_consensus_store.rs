use super::*;

use std::fs;
use std::path::{Path, PathBuf};

const MAX_GENERATIONS: usize = 4096;

const PREFIX: &str = "novbit-generation-";
const SUFFIX: &str = ".bin";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GenerationReference {
    pub generation: u64,
    pub consensus: TrustedReference,
}

#[derive(Clone)]
pub(crate) struct RecoveredGeneration {
    pub reference: GenerationReference,
    pub chain: ActiveChain,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedReorganization {
    pub reorganization: Reorganization,
    pub generation: Option<GenerationReference>,
}

pub(crate) struct ConsensusStore {
    directory: PathBuf,
    anchor: ArchiveAnchor,
}

fn generation_name(generation: u64) -> String {
    format!(
        "{}{:020}{}",
        PREFIX,
        generation,
        SUFFIX
    )
}

fn parse_generation(name: &str) -> Option<u64> {
    let value = name
        .strip_prefix(PREFIX)?
        .strip_suffix(SUFFIX)?;

    if value.len() != 20 ||
       !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let generation = value.parse::<u64>().ok()?;

    if generation == 0 ||
       generation_name(generation) != name {
        return None;
    }

    Some(generation)
}

fn preferred(
    candidate: TrustedReference,
    current: TrustedReference,
) -> bool {
    candidate.total_work > current.total_work
        || (
            candidate.total_work == current.total_work
            && candidate.tip < current.tip
        )
}

impl ConsensusStore {
    // Use a dedicated experimental directory.
    // The caller must enforce exclusive writer access.
    pub(crate) fn open(
        directory: &Path,
        anchor: ArchiveAnchor,
    ) -> Result<Self, &'static str> {
        ActiveChain::experimental(
            anchor.chain_id,
            anchor.checkpoint,
            anchor.timestamp,
        )?;

        let metadata = fs::symlink_metadata(directory)
            .map_err(|_| "store directory missing")?;

        if !metadata.is_dir() ||
           metadata.file_type().is_symlink() {
            return Err("invalid store directory");
        }

        let directory = fs::canonicalize(directory)
            .map_err(|_| "cannot resolve store directory")?;

        Ok(Self {
            directory,
            anchor,
        })
    }

    pub(crate) fn generation_path(
        &self,
        generation: u64,
    ) -> Result<PathBuf, &'static str> {
        if generation == 0 {
            return Err("invalid generation");
        }

        Ok(self.directory.join(
            generation_name(generation)
        ))
    }

    fn generations(
        &self,
    ) -> Result<Vec<u64>, &'static str> {
        let entries = fs::read_dir(&self.directory)
            .map_err(|_| "cannot enumerate generations")?;

        let mut generations = Vec::new();

        for entry in entries {
            let entry = entry
                .map_err(|_| "cannot read generation entry")?;

            let name = entry.file_name();

            let Some(name) = name.to_str() else {
                continue;
            };

            let Some(generation) =
                parse_generation(name)
            else {
                continue;
            };

            generations.push(generation);

            if generations.len() > MAX_GENERATIONS {
                return Err("too many generations");
            }
        }

        generations.sort_unstable();

        Ok(generations)
    }

    fn load_generation(
        &self,
        generation: u64,
        now: u64,
    ) -> Result<RecoveredGeneration, &'static str> {
        let path = self.generation_path(generation)?;

        let metadata = fs::symlink_metadata(&path)
            .map_err(|_| "generation missing")?;

        if !metadata.is_file() ||
           metadata.file_type().is_symlink() {
            return Err("invalid generation file");
        }

        let chain = load(
            &path,
            self.anchor,
            now,
        )?;

        Ok(RecoveredGeneration {
            reference: GenerationReference {
                generation,
                consensus: reference(&chain),
            },
            chain,
        })
    }

    // Best valid branch, not merely newest filename.
    // This is recovery without an external trust reference.
    pub(crate) fn recover(
        &self,
        now: u64,
    ) -> Result<Option<RecoveredGeneration>, &'static str> {
        let generations = self.generations()?;

        let mut best: Option<RecoveredGeneration> = None;

        for generation in generations.iter().copied() {
            let Ok(candidate) =
                self.load_generation(generation, now)
            else {
                continue;
            };

            let wins = match &best {
                None => true,
                Some(current) => {
                    preferred(
                        candidate.reference.consensus,
                        current.reference.consensus,
                    ) || (
                        candidate.reference.consensus
                            == current.reference.consensus
                        && candidate.reference.generation
                            > current.reference.generation
                    )
                }
            };

            if wins {
                best = Some(candidate);
            }
        }

        if best.is_none() && !generations.is_empty() {
            return Err("no valid generation");
        }

        Ok(best)
    }

    // Strict recovery: never silently fall back.
    // The reference must come from a trusted source.
    pub(crate) fn recover_checked(
        &self,
        trusted: GenerationReference,
        now: u64,
    ) -> Result<RecoveredGeneration, &'static str> {
        let recovered = self.load_generation(
            trusted.generation,
            now,
        )?;

        if recovered.reference != trusted {
            return Err("trusted generation mismatch");
        }

        Ok(recovered)
    }

    // Append-only persistence.
    // A failed write never deletes an older generation.
    pub(crate) fn persist(
        &self,
        chain: &ActiveChain,
        now: u64,
    ) -> Result<GenerationReference, &'static str> {
        // Validate the candidate before writing.
        encode(chain, self.anchor, now)?;

        if let Some(current) = self.recover(now)? {
            let candidate = reference(chain);
            let existing = current.reference.consensus;

            if candidate == existing {
                return Ok(current.reference);
            }

            if !preferred(candidate, existing) {
                return Err("inferior consensus generation");
            }
        }

        let generations = self.generations()?;

        if generations.len() >= MAX_GENERATIONS {
            return Err("generation limit reached");
        }

        let generation = generations.last()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or("generation overflow")?;

        let path = self.generation_path(generation)?;

        save_new(
            &path,
            chain,
            self.anchor,
            now,
        )?;

        // Read back and independently reconstruct consensus.
        let restored = self.load_generation(
            generation,
            now,
        )?;

        if restored.reference.consensus != reference(chain)
            || restored.chain.active != chain.active
            || block_ids(&restored.chain.blocks)?
                != block_ids(&chain.blocks)? {
            return Err("persisted consensus mismatch");
        }

        // Directory synchronization on supported Unix systems.
        // Windows durability requires separate platform testing.
        #[cfg(unix)]
        {
            fs::File::open(&self.directory)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| "directory synchronization failure")?;
        }

        Ok(restored.reference)
    }

    // Stage the replacement in memory, persist it, then commit.
    // On error the caller must recover before retrying:
    // a complete archive may already exist on disk.
    pub(crate) fn consider_and_save(
        &self,
        active: &mut ActiveChain,
        challenger: &[MinedBlock],
        now: u64,
    ) -> Result<PersistedReorganization, &'static str> {
        encode(active, self.anchor, now)?;

        match self.recover(now)? {
            Some(current) => {
                if current.reference.consensus
                    != reference(active) {
                    return Err("active consensus differs from store");
                }
            }
            None => {
                return Err("initial consensus not persisted");
            }
        }

        let mut replacement = active.clone();

        let reorganization =
            replacement.consider(challenger, now)?;

        if !reorganization.changed {
            return Ok(PersistedReorganization {
                reorganization,
                generation: None,
            });
        }

        let generation = self.persist(
            &replacement,
            now,
        )?;

        // Commit only after successful write and read-back.
        *active = replacement;

        Ok(PersistedReorganization {
            reorganization,
            generation: Some(generation),
        })
    }
}


#[cfg(test)]
mod consensus_store_tests {
    use super::*;
    use crate::quantum_mining::mining_header;
    use crate::quantum_pow::{search, MAX_ATTEMPTS};
    use crate::quantum_money::UNIT;
    use crate::quantum::{generate_keys, key_id};
    use crate::quantum_transaction::{
        Transaction, sign_transaction
    };
    use std::sync::atomic::{
        AtomicBool, AtomicU64, Ordering
    };

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const A: Id = [8; 32];
    const B: Id = [9; 32];
    const R: Id = [7; 32];
    const START: u64 = 100_000;
    const NOW: u64 = 1_000_000;

    static SERIAL: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            loop {
                let serial = SERIAL.fetch_add(
                    1, Ordering::Relaxed
                );

                let path = std::env::temp_dir().join(
                    format!(
                        "novbit-7h-{}-{}",
                        std::process::id(),
                        serial
                    )
                );

                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind()
                        == std::io::ErrorKind::AlreadyExists
                        => continue,
                    Err(error) => panic!("{}", error),
                }
            }
        }

        fn store(&self) -> ConsensusStore {
            ConsensusStore::open(
                &self.0, anchor()
            ).unwrap()
        }
    }

    impl Drop for TestDirectory {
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

    fn append(
        blocks: &mut Vec<MinedBlock>,
        miner: Id,
        entries: Vec<BlockEntry>,
        time: u64,
    ) {
        let selector = fresh().selector;

        let mut state = selector
            .validate(blocks, NOW)
            .unwrap().state;

        let (block, coinbase) = state
            .build(miner, entries, time)
            .unwrap();

        let header = mining_header(
            &block, &miner, coinbase,
            state.next_bits()
        ).unwrap();

        let work = search(
            &header,
            MAX_ATTEMPTS,
            &AtomicBool::new(false)
        ).unwrap().unwrap();

        state.apply(
            &block, miner, coinbase, &work, NOW
        ).unwrap();

        blocks.push(MinedBlock {
            block, miner, coinbase, work
        });
    }

    fn branch(
        count: u64,
        interval: u64,
        miner: Id,
    ) -> Vec<MinedBlock> {
        let mut blocks = Vec::new();

        for h in 1..=count {
            append(
                &mut blocks,
                miner,
                vec![],
                START + h * interval
            );
        }

        blocks
    }

    fn activate(blocks: &[MinedBlock]) -> ActiveChain {
        let mut chain = fresh();
        chain.consider(blocks, NOW).unwrap();
        chain
    }

    fn chain(count: u64, miner: Id) -> ActiveChain {
        activate(&branch(count, 600, miner))
    }

    fn same(a: &ActiveChain, b: &ActiveChain) {
        assert_eq!(a.active, b.active);
        assert_eq!(reference(a), reference(b));

        assert_eq!(
            block_ids(&a.blocks).unwrap(),
            block_ids(&b.blocks).unwrap()
        );

        assert!(a.invariant());
        assert!(b.invariant());
    }

    fn payment_fork()
        -> (Vec<MinedBlock>, Vec<MinedBlock>, Id)
    {
        let (public, secret) = generate_keys().unwrap();
        let owner = key_id(&public);

        let mut base = Vec::new();

        for h in 1..=100 {
            let miner = if h == 1 { owner } else { A };

            append(
                &mut base, miner, vec![],
                START + h * 600
            );
        }

        let time = START + 101 * 600;

        let transaction = sign_transaction(
            Transaction {
                network: NETWORK.to_vec(),
                version: VERSION,
                chain_id: CHAIN,
                sender: owner,
                recipient: R,
                amount: 10 * UNIT,
                fee: UNIT,
                nonce: 1,
                valid_from: time - 1,
                expires_at: time + 600,
            },
            &public,
            &secret
        ).unwrap();

        let payment = BlockEntry {
            transaction,
            public,
        };

        let mut old = base.clone();
        let mut new = base;

        append(&mut old, A, vec![payment], time);
        append(&mut new, B, vec![], time);
        append(&mut new, B, vec![], time + 600);

        (old, new, owner)
    }

    // GROUP A - GENERATIONS

    #[test]
    fn store7h_01_empty_directory() {
        let dir = TestDirectory::new();
        let store = dir.store();

        assert!(store.recover(NOW).unwrap().is_none());
    }

    #[test]
    fn store7h_02_generation_name() {
        assert_eq!(
            generation_name(1),
            "novbit-generation-00000000000000000001.bin"
        );

        assert_eq!(
            parse_generation(&generation_name(u64::MAX)),
            Some(u64::MAX)
        );
    }

    #[test]
    fn store7h_03_invalid_generation_names() {
        for name in [
            "",
            "novbit-generation-1.bin",
            "novbit-generation-00000000000000000000.bin",
            "novbit-generation-00000000000000000001.tmp",
            "novbit-generation-99999999999999999999.bin",
        ] {
            assert_eq!(parse_generation(name), None);
        }

        let dir = TestDirectory::new();
        assert!(dir.store().generation_path(0).is_err());
    }

    #[test]
    fn store7h_04_initial_generation() {
        let dir = TestDirectory::new();
        let store = dir.store();

        let saved = store.persist(&fresh(), NOW).unwrap();

        assert_eq!(saved.generation, 1);
        assert!(store.generation_path(1).unwrap().is_file());

        let restored = store.recover(NOW).unwrap().unwrap();

        assert_eq!(restored.reference, saved);
        same(&restored.chain, &fresh());
    }

    #[test]
    fn store7h_05_identical_generation_idempotent() {
        let dir = TestDirectory::new();
        let store = dir.store();
        let active = chain(2, A);

        let first = store.persist(&active, NOW).unwrap();
        let second = store.persist(&active, NOW).unwrap();

        assert_eq!(first, second);
        assert_eq!(store.generations().unwrap(), vec![1]);
    }

    // GROUP B - PERSISTENCE AND RECOVERY

    #[test]
    fn store7h_06_restart() {
        let dir = TestDirectory::new();
        let active = chain(3, A);

        let saved = dir.store()
            .persist(&active, NOW).unwrap();

        let restored = dir.store()
            .recover(NOW).unwrap().unwrap();

        assert_eq!(saved, restored.reference);
        same(&active, &restored.chain);
    }

    #[test]
    fn store7h_07_successive_generations() {
        let dir = TestDirectory::new();
        let store = dir.store();

        for h in 1..=3 {
            let saved = store.persist(
                &chain(h, A), NOW
            ).unwrap();

            assert_eq!(saved.generation, h);
        }

        assert_eq!(
            store.generations().unwrap(),
            vec![1, 2, 3]
        );

        assert_eq!(
            store.recover(NOW).unwrap()
                .unwrap().chain.height(),
            3
        );
    }

    #[test]
    fn store7h_08_old_archive_unchanged() {
        let dir = TestDirectory::new();
        let store = dir.store();

        store.persist(&chain(1, A), NOW).unwrap();

        let path = store.generation_path(1).unwrap();
        let original = fs::read(&path).unwrap();

        store.persist(&chain(2, A), NOW).unwrap();

        assert_eq!(fs::read(path).unwrap(), original);
    }

    #[test]
    fn store7h_09_inferior_branch_rejected() {
        let dir = TestDirectory::new();
        let store = dir.store();
        let active = chain(4, A);

        store.persist(&active, NOW).unwrap();

        assert!(store.persist(&chain(2, B), NOW).is_err());

        assert_eq!(store.generations().unwrap(), vec![1]);

        same(
            &store.recover(NOW).unwrap().unwrap().chain,
            &active
        );
    }

    #[test]
    fn store7h_10_best_work_not_filename() {
        let dir = TestDirectory::new();
        let store = dir.store();

        let strong = chain(4, A);
        let weak = chain(2, B);

        store.persist(&strong, NOW).unwrap();

        save_new(
            &store.generation_path(99).unwrap(),
            &weak, anchor(), NOW
        ).unwrap();

        let recovered = store.recover(NOW).unwrap().unwrap();

        assert_eq!(recovered.reference.generation, 1);
        same(&recovered.chain, &strong);
    }

    // GROUP C - CORRUPTION AND INTERRUPTION

    #[test]
    fn store7h_11_truncated_latest_generation() {
        let dir = TestDirectory::new();
        let store = dir.store();
        let old = chain(1, A);

        store.persist(&old, NOW).unwrap();

        fs::write(
            store.generation_path(2).unwrap(),
            b"incomplete archive"
        ).unwrap();

        same(
            &store.recover(NOW).unwrap().unwrap().chain,
            &old
        );
    }

    #[test]
    fn store7h_12_corrupted_checksum() {
        let dir = TestDirectory::new();
        let store = dir.store();

        store.persist(&chain(1, A), NOW).unwrap();
        store.persist(&chain(2, A), NOW).unwrap();

        let path = store.generation_path(2).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;

        bytes[last] ^= 1;
        fs::write(path, bytes).unwrap();

        assert_eq!(
            store.recover(NOW).unwrap()
                .unwrap().reference.generation,
            1
        );
    }

    #[test]
    fn store7h_13_all_generations_invalid() {
        let dir = TestDirectory::new();
        let store = dir.store();

        fs::write(
            store.generation_path(1).unwrap(),
            b"invalid"
        ).unwrap();

        assert!(store.recover(NOW).is_err());
        assert!(store.persist(&fresh(), NOW).is_err());
    }

    #[test]
    fn store7h_14_unrelated_files_ignored() {
        let dir = TestDirectory::new();
        let store = dir.store();

        fs::write(
            dir.0.join("unfinished.tmp"),
            b"partial"
        ).unwrap();

        fs::write(
            dir.0.join("notes.txt"),
            b"test"
        ).unwrap();

        assert!(store.recover(NOW).unwrap().is_none());

        assert_eq!(
            store.persist(&fresh(), NOW)
                .unwrap().generation,
            1
        );
    }

    #[test]
    fn store7h_15_skip_damaged_generation_number() {
        let dir = TestDirectory::new();
        let store = dir.store();

        store.persist(&chain(1, A), NOW).unwrap();

        let damaged = store.generation_path(2).unwrap();

        fs::write(&damaged, b"partial").unwrap();

        let saved = store.persist(
            &chain(3, A), NOW
        ).unwrap();

        assert_eq!(saved.generation, 3);
        assert_eq!(fs::read(damaged).unwrap(), b"partial");
    }

    // GROUP D - TRUSTED REFERENCES

    #[test]
    fn store7h_16_trusted_reference() {
        let dir = TestDirectory::new();
        let store = dir.store();
        let active = chain(3, A);

        let trusted = store.persist(&active, NOW).unwrap();

        let restored = dir.store()
            .recover_checked(trusted, NOW).unwrap();

        same(&restored.chain, &active);
    }

    #[test]
    fn store7h_17_wrong_trusted_tip() {
        let dir = TestDirectory::new();
        let store = dir.store();

        let mut trusted = store.persist(
            &chain(2, A), NOW
        ).unwrap();

        trusted.consensus.tip[0] ^= 1;

        assert!(store.recover_checked(trusted, NOW).is_err());
    }

    #[test]
    fn store7h_18_wrong_trusted_work() {
        let dir = TestDirectory::new();
        let store = dir.store();

        let mut trusted = store.persist(
            &chain(2, A), NOW
        ).unwrap();

        trusted.consensus.total_work += 1;

        assert!(store.recover_checked(trusted, NOW).is_err());
    }

    #[test]
    fn store7h_19_missing_trusted_generation() {
        let dir = TestDirectory::new();
        let store = dir.store();

        store.persist(&chain(1, A), NOW).unwrap();

        let trusted = store.persist(
            &chain(2, A), NOW
        ).unwrap();

        fs::remove_file(
            store.generation_path(2).unwrap()
        ).unwrap();

        assert!(store.recover_checked(trusted, NOW).is_err());

        assert_eq!(
            store.recover(NOW).unwrap()
                .unwrap().reference.generation,
            1
        );
    }

    #[test]
    fn store7h_20_rollback_substitution() {
        let dir = TestDirectory::new();
        let store = dir.store();

        store.persist(&chain(1, A), NOW).unwrap();

        let trusted = store.persist(
            &chain(3, A), NOW
        ).unwrap();

        fs::copy(
            store.generation_path(1).unwrap(),
            store.generation_path(2).unwrap()
        ).unwrap();

        assert!(store.recover_checked(trusted, NOW).is_err());
    }

    // GROUP E - PERSISTENT REORGANIZATIONS

    #[test]
    fn store7h_21_extension_and_commit() {
        let dir = TestDirectory::new();
        let store = dir.store();
        let mut active = chain(1, A);

        store.persist(&active, NOW).unwrap();

        let challenger = branch(2, 600, A);

        let report = store.consider_and_save(
            &mut active, &challenger, NOW
        ).unwrap();

        assert!(report.reorganization.changed);
        assert_eq!(report.generation.unwrap().generation, 2);

        same(
            &active,
            &store.recover(NOW).unwrap().unwrap().chain
        );
    }

    #[test]
    fn store7h_22_no_change_no_write() {
        let dir = TestDirectory::new();
        let store = dir.store();
        let mut active = chain(3, A);

        store.persist(&active, NOW).unwrap();

        let report = store.consider_and_save(
            &mut active, &branch(2, 600, B), NOW
        ).unwrap();

        assert!(!report.reorganization.changed);
        assert!(report.generation.is_none());
        assert_eq!(store.generations().unwrap(), vec![1]);
    }

    #[test]
    fn store7h_23_shorter_heavier_branch() {
        let dir = TestDirectory::new();
        let store = dir.store();

        let mut active = activate(&branch(12, 1500, A));

        store.persist(&active, NOW).unwrap();

        let challenger = branch(11, 100, B);
        let previous_work = active.total_work();

        let report = store.consider_and_save(
            &mut active, &challenger, NOW
        ).unwrap();

        assert!(report.reorganization.changed);
        assert_eq!(active.height(), 11);
        assert!(active.total_work() > previous_work);

        same(
            &active,
            &store.recover(NOW).unwrap().unwrap().chain
        );
    }

    #[test]
    fn store7h_24_deterministic_equal_work() {
        let dir = TestDirectory::new();
        let store = dir.store();

        let first = chain(2, A);
        let second = chain(2, B);

        assert_eq!(first.total_work(), second.total_work());

        save_new(
            &store.generation_path(1).unwrap(),
            &first, anchor(), NOW
        ).unwrap();

        save_new(
            &store.generation_path(2).unwrap(),
            &second, anchor(), NOW
        ).unwrap();

        let restored = store.recover(NOW).unwrap().unwrap();

        assert_eq!(
            restored.chain.tip(),
            first.tip().min(second.tip())
        );
    }

    #[test]
    fn store7h_25_continue_after_restart() {
        let dir = TestDirectory::new();

        dir.store().persist(
            &chain(2, A), NOW
        ).unwrap();

        let store = dir.store();

        let mut active = store.recover(NOW)
            .unwrap().unwrap().chain;

        let mut next = active.blocks.clone();

        append(
            &mut next, A, vec![],
            START + 3 * 600
        );

        store.consider_and_save(
            &mut active, &next, NOW
        ).unwrap();

        assert_eq!(active.height(), 3);

        same(
            &active,
            &dir.store().recover(NOW).unwrap().unwrap().chain
        );
    }

    // GROUP F - ATOMICITY AND MONETARY STATE

    #[test]
    fn store7h_26_invalid_challenger_atomic() {
        let dir = TestDirectory::new();
        let store = dir.store();
        let mut active = chain(2, A);

        store.persist(&active, NOW).unwrap();

        let before = active.clone();
        let mut challenger = branch(3, 600, B);

        challenger.last_mut().unwrap().coinbase += 1;

        assert!(store.consider_and_save(
            &mut active, &challenger, NOW
        ).is_err());

        same(&active, &before);

        assert_eq!(store.generations().unwrap(), vec![1]);
    }

    #[test]
    fn store7h_27_storage_unavailable_atomic() {
        let dir = TestDirectory::new();
        let store = dir.store();
        let mut active = chain(2, A);

        store.persist(&active, NOW).unwrap();

        let before = active.clone();

        fs::remove_dir_all(&dir.0).unwrap();

        assert!(store.consider_and_save(
            &mut active, &branch(3, 600, B), NOW
        ).is_err());

        same(&active, &before);
    }

    #[test]
    fn store7h_28_stale_memory_rejected() {
        let dir = TestDirectory::new();
        let store = dir.store();

        let mut active = chain(1, A);
        let before = active.clone();

        store.persist(&chain(3, B), NOW).unwrap();

        assert!(store.consider_and_save(
            &mut active, &branch(4, 600, A), NOW
        ).is_err());

        same(&active, &before);
        assert_eq!(store.generations().unwrap(), vec![1]);
    }

    #[test]
    fn store7h_29_payment_nonce_and_supply_restored() {
        let dir = TestDirectory::new();
        let store = dir.store();

        let (old, new, owner) = payment_fork();

        let mut active = activate(&old);

        assert_eq!(active.balance(&owner), 39 * UNIT);
        assert_eq!(active.balance(&R), 10 * UNIT);
        assert_eq!(active.last_nonce(&owner), 1);

        store.persist(&active, NOW).unwrap();

        store.consider_and_save(
            &mut active, &new, NOW
        ).unwrap();

        let restored = dir.store().recover(NOW)
            .unwrap().unwrap().chain;

        assert_eq!(restored.balance(&owner), 50 * UNIT);
        assert_eq!(restored.balance(&R), 0);
        assert_eq!(restored.last_nonce(&owner), 0);
        assert_eq!(restored.issued(), 5100 * UNIT);

        assert_eq!(
            restored.balance(&owner)
                + restored.balance(&A)
                + restored.balance(&B)
                + restored.balance(&R),
            restored.issued()
        );

        same(&active, &restored);
    }

    #[test]
    fn store7h_30_common_reward_becomes_immature() {
        let dir = TestDirectory::new();
        let store = dir.store();

        let owner = [17; 32];

        let mut common = Vec::new();

        append(
            &mut common, owner, vec![],
            START + 600
        );

        let mut old = common.clone();
        let mut new = common;

        for h in 2..=101 {
            append(
                &mut old, A, vec![],
                START + 600 + (h - 1) * 1500
            );
        }

        for h in 2..=100 {
            append(
                &mut new, B, vec![],
                START + h * 600
            );
        }

        let mut active = activate(&old);
        let challenger = activate(&new);

        assert_eq!(active.height(), 101);
        assert_eq!(active.balance(&owner), 50 * UNIT);
        assert_eq!(active.available(&owner).unwrap(), 50 * UNIT);

        assert_eq!(challenger.height(), 100);
        assert_eq!(challenger.balance(&owner), 50 * UNIT);
        assert_eq!(challenger.available(&owner).unwrap(), 0);

        assert!(challenger.total_work() > active.total_work());

        store.persist(&active, NOW).unwrap();

        let report = store.consider_and_save(
            &mut active, &new, NOW
        ).unwrap();

        assert!(report.reorganization.changed);
        assert_eq!(report.reorganization.common_height, 1);

        let restored = dir.store().recover(NOW)
            .unwrap().unwrap().chain;

        assert_eq!(restored.height(), 100);
        assert_eq!(restored.balance(&owner), 50 * UNIT);
        assert_eq!(restored.available(&owner).unwrap(), 0);

        same(&active, &restored);
    }
}


#[path = "quantum_consensus_secure_store.rs"]
pub(crate) mod quantum_consensus_secure_store;
