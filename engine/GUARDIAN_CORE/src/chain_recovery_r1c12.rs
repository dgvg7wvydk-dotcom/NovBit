use std::fs;
use std::path::{Path, PathBuf};

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;

use crate::chain_storage_r1c11b::{
    load,
    save_new,
    RestoredChain,
    SnapshotIdentity,
    StorageError,
};

pub const MAX_GENERATIONS: usize = 32;
pub const MAX_DIRECTORY_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    Io,
    Limit,
    NoValidSnapshot,
    AmbiguousWork,
    ExpectedSnapshotMissing,
    InvalidGeneration,
    Storage,
    InsufficientWork,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedSnapshot {
    pub path: PathBuf,
    pub error: StorageError,
}

pub struct RecoveryOutcome {
    pub generation: u64,
    pub identity: SnapshotIdentity,
    pub restored: RestoredChain,
    pub rejected: Vec<RejectedSnapshot>,
    pub valid_generations: usize,
}

fn identity(
    state: &ConsensusState,
) -> SnapshotIdentity {

    SnapshotIdentity {
        height: state.height(),
        tip: state.tip(),
        work: state.work(),
    }
}

fn generation_name(
    generation: u64,
) -> String {

    format!(
        "generation-{:020}.bin",
        generation
    )
}

fn parse_generation(
    name: &str,
) -> Option<u64> {

    let digits = name
        .strip_prefix("generation-")?
        .strip_suffix(".bin")?;

    if digits.len() != 20 {
        return None;
    }

    if !digits.bytes().all(
        |b| b.is_ascii_digit()
    ) {
        return None;
    }

    let number = digits.parse::<u64>().ok()?;

    if number == 0 {
        return None;
    }

    Some(number)
}

fn candidates(
    directory: &Path,
) -> Result<Vec<(u64, PathBuf)>, RecoveryError> {

    let metadata = fs::symlink_metadata(directory)
        .map_err(|_| RecoveryError::Io)?;

    if !metadata.is_dir() ||
        metadata.file_type().is_symlink() {

        return Err(RecoveryError::Io);
    }

    let entries = fs::read_dir(directory)
        .map_err(|_| RecoveryError::Io)?;

    let mut result = Vec::new();

    for (index, entry) in entries.enumerate() {

        if index >= MAX_DIRECTORY_ENTRIES {
            return Err(RecoveryError::Limit);
        }

        let entry = entry
            .map_err(|_| RecoveryError::Io)?;

        let name = entry.file_name();

        let Some(name) = name.to_str() else {
            continue;
        };

        let Some(generation) =
            parse_generation(name)
        else {
            continue;
        };

        let kind = entry.file_type()
            .map_err(|_| RecoveryError::Io)?;

        if !kind.is_file() || kind.is_symlink() {
            continue;
        }

        if result.len() >= MAX_GENERATIONS {
            return Err(RecoveryError::Limit);
        }

        result.push((
            generation,
            entry.path(),
        ));
    }

    result.sort_by_key(
        |(generation, _)| *generation
    );

    Ok(result)
}

pub fn recover(
    directory: &Path,
    base: &ConsensusState,
    now: u64,
    expected: Option<SnapshotIdentity>,
) -> Result<RecoveryOutcome, RecoveryError> {

    let mut best: Option<(
        u64,
        SnapshotIdentity,
        RestoredChain,
    )> = None;

    let mut rejected = Vec::new();
    let mut valid_generations = 0usize;
    let mut ambiguous = false;

    for (generation, path) in
        candidates(directory)?
    {

        let restored = match load(
            &path,
            base,
            now,
            None,
        ) {

            Ok(restored) => restored,

            Err(error) => {

                rejected.push(
                    RejectedSnapshot {
                        path,
                        error,
                    }
                );

                continue;
            }
        };

        let id = identity(
            restored.chain.state()
        );

        valid_generations += 1;

        if let Some(expected) = expected {

            if id != expected {
                continue;
            }
        }

        match best.as_ref() {

            None => {

                best = Some((
                    generation,
                    id,
                    restored,
                ));

                ambiguous = false;
            }

            Some((_, current, _))
                if id.work > current.work => {

                best = Some((
                    generation,
                    id,
                    restored,
                ));

                ambiguous = false;
            }

            Some((_, current, _))
                if id.work == current.work => {

                if id != *current {

                    ambiguous = true;

                } else {

                    best = Some((
                        generation,
                        id,
                        restored,
                    ));
                }
            }

            _ => {}
        }
    }

    if ambiguous {
        return Err(
            RecoveryError::AmbiguousWork
        );
    }

    let Some((
        generation,
        identity,
        restored,
    )) = best else {

        return Err(
            if expected.is_some() {
                RecoveryError::ExpectedSnapshotMissing
            } else {
                RecoveryError::NoValidSnapshot
            }
        );
    };

    Ok(RecoveryOutcome {
        generation,
        identity,
        restored,
        rejected,
        valid_generations,
    })
}

pub fn publish_generation(
    directory: &Path,
    base: &ConsensusState,
    blocks: &[Block],
    now: u64,
    current: Option<SnapshotIdentity>,
) -> Result<(u64, SnapshotIdentity), RecoveryError> {

    let files = candidates(directory)?;

    if files.len() >= MAX_GENERATIONS {
        return Err(RecoveryError::Limit);
    }

    let mut state = base.clone();

    for block in blocks {

        state.apply_block(block, now)
            .map_err(
                |_| RecoveryError::Storage
            )?;
    }

    let next = identity(&state);

    if let Some(current) = current {

        if next.work <= current.work {
            return Err(
                RecoveryError::InsufficientWork
            );
        }
    }

    let generation = files.last()
        .map(|(number, _)| *number)
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(
            RecoveryError::InvalidGeneration
        )?;

    let path = directory.join(
        generation_name(generation)
    );

    let saved = save_new(
        &path,
        base,
        blocks,
        now,
    ).map_err(
        |_| RecoveryError::Storage
    )?;

    if saved != next {
        return Err(RecoveryError::Storage);
    }

    Ok((generation, saved))
}

#[cfg(test)]
mod tests {

    use super::*;

    use novbit_bulletproofs::block::Coinbase;

    use novbit_bulletproofs::consensus::valid_work;

    use novbit_bulletproofs::crypto::{
        create_output,
        generate_key,
        public_key,
        random_blinding,
    };

    use novbit_bulletproofs::money::{
        reward, UNIT,
    };

    use std::sync::atomic::{
        AtomicU64,
        Ordering,
    };

    const NOW: u64 = 200_000;

    static NEXT: AtomicU64 =
        AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {

        fn new() -> Self {

            let counter = NEXT.fetch_add(
                1, Ordering::Relaxed,
            );

            let time = std::time::SystemTime::now()
                .duration_since(
                    std::time::UNIX_EPOCH
                ).unwrap().as_nanos();

            let path = std::env::temp_dir()
                .join(format!(
                    "novbit-recovery-{}-{}-{}",
                    std::process::id(),
                    time,
                    counter
                ));

            fs::create_dir(&path).unwrap();

            Self(path)
        }

        fn file(&self, n: u64) -> PathBuf {

            self.0.join(
                generation_name(n)
            )
        }
    }

    impl Drop for TestDirectory {

        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn base() -> ConsensusState {

        ConsensusState::experimental_reference(
            [93; 32],
            100_000,
        ).unwrap()
    }

    fn branch(count: usize) -> Vec<Block> {

        let mut state = base();
        let mut blocks = Vec::new();

        for _ in 0..count {

            let mut block = Block::new(
                state.height() + 1,
                state.tip(),
                state.timestamp() + 600,
                state.next_bits(),
            );

            let key = generate_key();
            let blind = random_blinding();

            block.coinbase = Some(Coinbase {
                id: [0; 32],
                output: create_output(
                    public_key(&key),
                    reward(block.height),
                    &blind,
                ).unwrap(),
                range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
                blinding: blind.to_bytes(),
            });

            block.enable_anchors().unwrap();
            block.seal().unwrap();

            let mut mined = false;

            for nonce in 0..1_000_000u64 {

                block.nonce = nonce;

                block.hash =
                    block.calculate_hash().unwrap();

                if valid_work(
                    &block.hash,
                    block.bits,
                ) {

                    mined = true;
                    break;
                }
            }

            assert!(mined);

            state.apply_block(
                &block, NOW,
            ).unwrap();

            blocks.push(block);
        }

        blocks
    }

    fn save(
        dir: &TestDirectory,
        generation: u64,
        blocks: &[Block],
    ) -> SnapshotIdentity {

        save_new(
            &dir.file(generation),
            &base(),
            blocks,
            NOW,
        ).unwrap()
    }

    #[test]
    fn recovery_01_empty_directory() {

        let dir = TestDirectory::new();

        assert!(matches!(
            recover(
                &dir.0, &base(), NOW, None,
            ),
            Err(RecoveryError::NoValidSnapshot)
        ));
    }

    #[test]
    fn recovery_02_single_generation() {

        let dir = TestDirectory::new();

        let id = save(
            &dir, 1, &branch(1),
        );

        let recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        assert_eq!(recovered.generation, 1);
        assert_eq!(recovered.identity, id);
    }

    #[test]
    fn recovery_03_highest_work() {

        let dir = TestDirectory::new();

        save(&dir, 1, &branch(1));

        let id = save(
            &dir, 2, &branch(3),
        );

        let recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        assert_eq!(recovered.identity, id);
        assert_eq!(recovered.generation, 2);
    }

    #[test]
    fn recovery_04_filename_not_authority() {

        let dir = TestDirectory::new();

        let id = save(
            &dir, 1, &branch(3),
        );

        save(&dir, 99, &branch(1));

        let recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        assert_eq!(recovered.identity, id);
        assert_eq!(recovered.generation, 1);
    }

    #[test]
    fn recovery_05_corrupted_latest() {

        let dir = TestDirectory::new();

        let id = save(
            &dir, 1, &branch(1),
        );

        fs::write(
            dir.file(2),
            b"corrupted",
        ).unwrap();

        let recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        assert_eq!(recovered.identity, id);
        assert_eq!(recovered.rejected.len(), 1);
    }

    #[test]
    fn recovery_06_partial_latest() {

        let dir = TestDirectory::new();

        save(&dir, 1, &branch(1));
        save(&dir, 2, &branch(2));

        let path = dir.file(2);

        let bytes = fs::read(&path).unwrap();

        fs::write(
            &path,
            &bytes[..bytes.len() / 2],
        ).unwrap();

        let recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        assert_eq!(recovered.generation, 1);
        assert_eq!(recovered.rejected.len(), 1);
    }

    #[test]
    fn recovery_07_all_corrupted() {

        let dir = TestDirectory::new();

        fs::write(
            dir.file(1), b"invalid",
        ).unwrap();

        assert!(matches!(
            recover(
                &dir.0, &base(), NOW, None,
            ),
            Err(RecoveryError::NoValidSnapshot)
        ));
    }

    #[test]
    fn recovery_08_equal_work_conflict() {

        let dir = TestDirectory::new();

        save(&dir, 1, &branch(1));
        save(&dir, 2, &branch(1));

        assert!(matches!(
            recover(
                &dir.0, &base(), NOW, None,
            ),
            Err(RecoveryError::AmbiguousWork)
        ));
    }

    #[test]
    fn recovery_09_identical_generations() {

        let dir = TestDirectory::new();

        let blocks = branch(2);

        save(&dir, 1, &blocks);
        save(&dir, 2, &blocks);

        let recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        assert_eq!(recovered.generation, 2);
        assert_eq!(recovered.valid_generations, 2);
    }

    #[test]
    fn recovery_10_trusted_reference() {

        let dir = TestDirectory::new();

        let id = save(
            &dir, 1, &branch(1),
        );

        save(&dir, 2, &branch(1));

        let recovered = recover(
            &dir.0, &base(), NOW, Some(id),
        ).unwrap();

        assert_eq!(recovered.identity, id);
    }

    #[test]
    fn recovery_11_missing_reference() {

        let dir = TestDirectory::new();

        save(&dir, 1, &branch(1));

        let expected = SnapshotIdentity {
            height: 999,
            tip: [99; 32],
            work: novbit_bulletproofs::difficulty::Work320::from_u128(999_999),
        };

        assert!(matches!(
            recover(
                &dir.0,
                &base(),
                NOW,
                Some(expected),
            ),
            Err(
                RecoveryError::ExpectedSnapshotMissing
            )
        ));
    }

    #[test]
    fn recovery_12_ignore_unrelated_files() {

        let dir = TestDirectory::new();

        save(&dir, 1, &branch(1));

        fs::write(
            dir.0.join("notes.txt"),
            b"unrelated",
        ).unwrap();

        let recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        assert_eq!(recovered.valid_generations, 1);
        assert!(recovered.rejected.is_empty());
    }

    #[test]
    fn recovery_13_generation_limit() {

        let dir = TestDirectory::new();

        for i in 1..=(MAX_GENERATIONS as u64 + 1) {

            fs::write(
                dir.file(i),
                b"invalid",
            ).unwrap();
        }

        assert!(matches!(
            recover(
                &dir.0, &base(), NOW, None,
            ),
            Err(RecoveryError::Limit)
        ));
    }

    #[test]
    fn recovery_14_directory_limit() {

        let dir = TestDirectory::new();

        for i in 0..=MAX_DIRECTORY_ENTRIES {

            fs::write(
                dir.0.join(format!("extra-{i}")),
                b"",
            ).unwrap();
        }

        assert!(matches!(
            recover(
                &dir.0, &base(), NOW, None,
            ),
            Err(RecoveryError::Limit)
        ));
    }

    #[test]
    fn recovery_15_publish_first() {

        let dir = TestDirectory::new();

        let (generation, id) =
            publish_generation(
                &dir.0,
                &base(),
                &branch(1),
                NOW,
                None,
            ).unwrap();

        assert_eq!(generation, 1);
        assert!(dir.file(1).exists());

        let recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        assert_eq!(recovered.identity, id);
    }

    #[test]
    fn recovery_16_publish_successor() {

        let dir = TestDirectory::new();

        let blocks = branch(3);

        let id = save(
            &dir, 1, &blocks[..1],
        );

        let before = fs::read(
            dir.file(1)
        ).unwrap();

        let (generation, _) =
            publish_generation(
                &dir.0,
                &base(),
                &blocks,
                NOW,
                Some(id),
            ).unwrap();

        assert_eq!(generation, 2);

        assert_eq!(
            fs::read(dir.file(1)).unwrap(),
            before
        );
    }

    #[test]
    fn recovery_17_reject_lower_work() {

        let dir = TestDirectory::new();

        let id = save(
            &dir, 1, &branch(3),
        );

        assert!(matches!(
            publish_generation(
                &dir.0,
                &base(),
                &branch(1),
                NOW,
                Some(id),
            ),
            Err(RecoveryError::InsufficientWork)
        ));

        assert!(!dir.file(2).exists());
    }

    #[test]
    fn recovery_18_reject_equal_work() {

        let dir = TestDirectory::new();

        let blocks = branch(1);

        let id = save(
            &dir, 1, &blocks,
        );

        assert!(matches!(
            publish_generation(
                &dir.0,
                &base(),
                &blocks,
                NOW,
                Some(id),
            ),
            Err(RecoveryError::InsufficientWork)
        ));
    }

    #[test]
    fn recovery_19_superior_work_resolves_tie() {

        let dir = TestDirectory::new();

        save(&dir, 1, &branch(1));
        save(&dir, 2, &branch(1));

        let id = save(
            &dir, 3, &branch(3),
        );

        let recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        assert_eq!(recovered.identity, id);
    }

    #[test]
    fn recovery_20_resume_consensus() {

        let dir = TestDirectory::new();

        let blocks = branch(3);

        save(&dir, 1, &blocks[..2]);

        let mut recovered = recover(
            &dir.0, &base(), NOW, None,
        ).unwrap();

        recovered.restored.chain.append(
            &blocks[2], NOW,
        ).unwrap();

        assert_eq!(
            recovered.restored.chain.state().tip(),
            blocks[2].hash
        );

        assert_eq!(
            recovered.restored.chain.state().issued(),
            4800 * UNIT
        );
    }
}