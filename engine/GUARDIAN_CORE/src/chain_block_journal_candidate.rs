//! Experimental incremental block journal; never use with historical funds.
//! Dedicated trusted local directory, single writer, no external modifications.
//! The caller supplies the trusted base and latest independently retained checkpoint.
//! No fork switching or pruning: a reorg needs a separate journal and validated switch.
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use novbit_bulletproofs::{
    block::Block,
    block_codec_r1c11a::{decode_block, encode_block, MAX_ENCODED_BLOCK},
    consensus::ConsensusState,
};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"NOVBJRN1";
const OVERHEAD: u64 = 8 + 4 + 32;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub height: u64,
    pub tip: [u8; 32],
}
impl Checkpoint {
    pub fn from_state(state: &ConsensusState) -> Self {
        Self { height: state.height(), tip: state.tip() }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub entries: u64,
    pub blocks: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Durability {
    // Successful file and directory sync calls, not a physical power-loss guarantee.
    FileAndDirectorySynced,
    // Windows candidate: file sync, but directory metadata persistence not established.
    FileSyncedOnly,
}

#[derive(Debug)]
pub enum JournalError {
    Io(std::io::Error),
    Format,
    Limit,
    Gap,
    Checkpoint,
    Codec,
    Consensus(&'static str),
    HeightOverflow,
    UnsupportedPlatform,
    Poisoned,
    // A published file may exist. Reopen and verify before retrying.
    PublicationUncertain(std::io::Error),
}
impl From<std::io::Error> for JournalError {
    fn from(error: std::io::Error) -> Self { Self::Io(error) }
}
type Result<T> = std::result::Result<T, JournalError>;

fn file_name(height: u64) -> String { format!("block-{height:020}.nvb") }

fn parse_height(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("block-")?.strip_suffix(".nvb")?;
    if digits.len() != 20 || !digits.bytes().all(|c| c.is_ascii_digit()) { return None; }
    digits.parse().ok()
}

fn record(block: &Block) -> Result<Vec<u8>> {
    let encoded = encode_block(block).map_err(|_| JournalError::Codec)?;
    if encoded.is_empty() || encoded.len() > MAX_ENCODED_BLOCK { return Err(JournalError::Limit); }
    let count = u32::try_from(encoded.len()).map_err(|_| JournalError::Limit)?;
    let mut out = Vec::with_capacity(encoded.len() + OVERHEAD as usize);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&encoded);
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

fn load_record(path: &Path, remaining_bytes: u64) -> Result<(Block, u64)> {
    // The directory must be trusted; check links and reject non-regular files.
    if !fs::symlink_metadata(path)?.file_type().is_file() { return Err(JournalError::Format); }
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    if size <= OVERHEAD { return Err(JournalError::Format); }
    if size > remaining_bytes || size > OVERHEAD + MAX_ENCODED_BLOCK as u64 {
        return Err(JournalError::Limit);
    }
    let mut data = Vec::with_capacity(size as usize);
    file.take(size.checked_add(1).ok_or(JournalError::Limit)?).read_to_end(&mut data)?;
    if data.len() as u64 != size || &data[..8] != MAGIC { return Err(JournalError::Format); }
    let declared = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    if declared == 0 || declared > MAX_ENCODED_BLOCK || declared + OVERHEAD as usize != data.len() {
        return Err(JournalError::Format);
    }
    let end = 12 + declared;
    if Sha256::digest(&data[..end]).as_slice() != &data[end..] { return Err(JournalError::Format); }
    let block = decode_block(&data[12..end]).map_err(|_| JournalError::Codec)?;
    Ok((block, size))
}

fn sync_directory(dir: &Path) -> std::io::Result<Durability> {
    #[cfg(unix)]
    { File::open(dir)?.sync_all()?; Ok(Durability::FileAndDirectorySynced) }
    #[cfg(windows)]
    { let _ = dir; Ok(Durability::FileSyncedOnly) }
    #[cfg(not(any(unix, windows)))]
    { let _ = dir; Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "unsupported platform")) }
}

/// No automatic truncation or fallback to an older chain. Unexpected committed
/// entries, gaps, corruption and checkpoint mismatch cause recovery to fail.
/// Pending files are ignored, counted in the directory-entry budget, and preserved.
/// The expected checkpoint MUST come from a trusted source outside this directory.
/// A valid tail deleted after that checkpoint cannot be detected locally.
pub struct BlockJournal {
    dir: PathBuf,
    state: ConsensusState,
    limits: Limits,
    records: u64,
    bytes: u64,
    entries: u64,
    poisoned: bool,
}
impl BlockJournal {
    pub fn open(dir: &Path, base: &ConsensusState, expected: Checkpoint,
                now: u64, limits: Limits) -> Result<Self> {
        if !cfg!(any(unix, windows)) { return Err(JournalError::UnsupportedPlatform); }
        if !fs::symlink_metadata(dir)?.file_type().is_dir() { return Err(JournalError::Format); }
        if expected.height < base.height() { return Err(JournalError::Checkpoint); }
        let mut state = base.clone();
        let mut checkpoint_seen = Checkpoint::from_state(base) == expected;
        if expected.height == base.height() && !checkpoint_seen { return Err(JournalError::Checkpoint); }
        let mut heights = Vec::new();
        let mut entries = 0u64;
        for entry in fs::read_dir(dir)? {
            entries = entries.checked_add(1).ok_or(JournalError::Limit)?;
            if entries > limits.entries { return Err(JournalError::Limit); }
            let entry = entry?;
            let os_name = entry.file_name();
            let name = os_name.to_str().ok_or(JournalError::Format)?;
            if name.starts_with("block-") && name.ends_with(".pending") { continue; }
            let h = parse_height(name).ok_or(JournalError::Format)?;
            if h <= base.height() { return Err(JournalError::Format); }
            if heights.len() as u64 >= limits.blocks { return Err(JournalError::Limit); }
            heights.push(h);
        }
        heights.sort_unstable();
        let mut bytes = 0u64;
        for &height in &heights {
            if Some(height) != state.height().checked_add(1) { return Err(JournalError::Gap); }
            let (block, size) = load_record(&dir.join(file_name(height)), limits.bytes - bytes)?;
            if block.height != height { return Err(JournalError::Format); }
            state.apply_block(&block, now).map_err(JournalError::Consensus)?;
            bytes += size; // load_record bounds size by the remaining budget.
            if state.height() == expected.height {
                if state.tip() != expected.tip { return Err(JournalError::Checkpoint); }
                checkpoint_seen = true;
            }
        }
        if !checkpoint_seen { return Err(JournalError::Checkpoint); }
        Ok(Self { dir: dir.to_path_buf(), state, limits,
            records: heights.len() as u64, bytes, entries, poisoned: false })
    }

    /// Last acknowledged state; after a write error this may be stale.
    /// Never continue mining or serving it as current while is_poisoned() is true.
    pub fn state(&self) -> &ConsensusState { &self.state }
    pub fn is_poisoned(&self) -> bool { self.poisoned }

    /// Validate before touching disk. Publish one immutable record without
    /// overwrite. State changes only after success, and any uncertain write
    /// forces reopening. The caller must handle the returned durability level.
    pub fn append(&mut self, block: &Block, now: u64) -> Result<Durability> {
        if self.poisoned { return Err(JournalError::Poisoned); }
        if self.records >= self.limits.blocks ||
           self.entries.checked_add(2).ok_or(JournalError::Limit)? > self.limits.entries {
            return Err(JournalError::Limit);
        }
        let height = self.state.height().checked_add(1).ok_or(JournalError::HeightOverflow)?;
        let mut candidate = self.state.clone();
        candidate.apply_block(block, now).map_err(JournalError::Consensus)?;
        let data = record(block)?;
        let next_bytes = self.bytes.checked_add(data.len() as u64).ok_or(JournalError::Limit)?;
        if next_bytes > self.limits.bytes { return Err(JournalError::Limit); }
        let result = self.publish(height, &data);
        match result {
            Ok(level) => {
                self.state = candidate;
                self.records += 1;
                self.bytes = next_bytes;
                self.entries += 1; // one committed record; pending removed.
                Ok(level)
            }
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }

    fn publish(&self, height: u64, data: &[u8]) -> Result<Durability> {
        let final_path = self.dir.join(file_name(height));
        let serial = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default().as_nanos();
        let pending = self.dir.join(format!("block-{height:020}-{}-{time}-{serial}.pending", std::process::id()));
        let mut file = OpenOptions::new().write(true).create_new(true).open(&pending)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("journal.open");
        #[cfg(test)]
        if crate::crash_lab_candidate::armed("journal.partial") {
            file.write_all(&data[..data.len()/2])?;
            crate::crash_lab_candidate::hit("journal.partial");
        }
        file.write_all(data)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("journal.written");
        file.sync_all()?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("journal.file_synced");
        drop(file);
        // Same directory, no overwrite. Failure does not justify deleting any
        // existing destination. No fallback to a copying or replacing rename.
        fs::hard_link(&pending, &final_path)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("journal.linked");
        sync_directory(&self.dir).map_err(JournalError::PublicationUncertain)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("journal.dir_synced");
        fs::remove_file(&pending).map_err(JournalError::PublicationUncertain)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("journal.pending_removed");
        let durability = sync_directory(&self.dir).map_err(JournalError::PublicationUncertain)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("journal.final_sync");
        Ok(durability)
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use novbit_bulletproofs::{
        block::Coinbase,
        crypto::{create_output, generate_key, public_key, random_blinding},
        money::{reward, supply_at},
        pow::{mine_for_consensus, MiningConfig},
    };
    use std::{sync::atomic::AtomicBool, time::{Duration, SystemTime, UNIX_EPOCH}};

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("novbit-journal-{}-{time}-{id}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn base() -> ConsensusState { ConsensusState::experimental_reference([93; 32], 100_000).unwrap() }
    fn limits() -> Limits { Limits { entries: 2060, blocks: 1100, bytes: 32 * 1024 * 1024 } }
    fn open(dir: &TestDir, base: &ConsensusState) -> BlockJournal {
        BlockJournal::open(&dir.0, base, Checkpoint::from_state(base), 1_000_000, limits()).unwrap()
    }
    fn template(state: &ConsensusState) -> Block {
        let mut b = Block::new(state.height() + 1, state.tip(), state.timestamp() + 600, state.next_bits());
        let key = generate_key();
        let blind = random_blinding();
        b.coinbase = Some(Coinbase {
            id: [0; 32],
            output: create_output(public_key(&key), reward(b.height), &blind).unwrap(),
            range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(b.height), &blind)]).unwrap(),
            blinding: blind.to_bytes(),
        });
        b
    }
    fn mine(template: &Block, state: &ConsensusState) -> Block {
        mine_for_consensus(template, state, MiningConfig {
            max_attempts: 1_000_000, max_duration: Duration::from_secs(30),
        }, &AtomicBool::new(false)).unwrap().block.expect("test mining budget")
    }
    fn append_one(journal: &mut BlockJournal) -> Block {
        let b = mine(&template(journal.state()), journal.state());
        journal.append(&b, b.timestamp).unwrap();
        b
    }

    #[test]
    fn journal_roundtrip_and_pending_ignored() {
        let dir = TestDir::new();
        let base = base();
        let mut journal = open(&dir, &base);
        let b = append_one(&mut journal);
        let expected = journal.state().clone();
        fs::write(dir.0.join("block-00000000000000000095-interrupted.pending"), b"partial").unwrap();
        drop(journal);
        let restored = BlockJournal::open(&dir.0, &base, Checkpoint::from_state(&expected),
            b.timestamp, limits()).unwrap();
        assert_eq!(restored.state(), &expected);
        assert!(dir.0.join("block-00000000000000000095-interrupted.pending").exists());
    }

    #[test]
    fn journal_rejected_block_does_not_write() {
        let dir = TestDir::new();
        let base = base();
        let mut journal = open(&dir, &base);
        let mut b = mine(&template(&base), &base);
        b.previous = [2; 32];
        assert!(matches!(journal.append(&b, b.timestamp), Err(JournalError::Consensus(_))));
        assert_eq!(journal.state(), &base);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
        assert!(!journal.is_poisoned());
    }

    #[test]
    fn journal_existing_destination_never_overwritten() {
        let dir = TestDir::new();
        let base = base();
        let mut first = open(&dir, &base);
        let mut stale = open(&dir, &base); // deliberately simulate caller violating single-writer rule
        let accepted = append_one(&mut first);
        let before = fs::read(dir.0.join(file_name(accepted.height))).unwrap();
        let competing = mine(&template(&base), &base);
        assert!(stale.append(&competing, competing.timestamp).is_err());
        assert!(stale.is_poisoned());
        assert_eq!(stale.state(), &base);
        assert!(matches!(stale.append(&competing, competing.timestamp), Err(JournalError::Poisoned)));
        assert_eq!(fs::read(dir.0.join(file_name(accepted.height))).unwrap(), before);
        assert_eq!(open(&dir, &base).state(), first.state());
    }

    #[test]
    fn journal_corruption_and_truncation_fail_closed() {
        let dir = TestDir::new();
        let base = base();
        let mut journal = open(&dir, &base);
        let b = append_one(&mut journal);
        let path = dir.0.join(file_name(b.height));
        let original = fs::read(&path).unwrap();
        let mut corrupt = original.clone();
        let last = corrupt.len()-1;
        corrupt[last] ^= 1;
        fs::write(&path, corrupt).unwrap();
        assert!(matches!(BlockJournal::open(&dir.0, &base, Checkpoint::from_state(&base),
            b.timestamp, limits()), Err(JournalError::Format)));
        fs::write(&path, &original[..original.len()-1]).unwrap();
        assert!(matches!(BlockJournal::open(&dir.0, &base, Checkpoint::from_state(&base),
            b.timestamp, limits()), Err(JournalError::Format)));
    }

    #[test]
    fn journal_missing_block_and_rollback_fail_closed() {
        let dir = TestDir::new();
        let base = base();
        let mut journal = open(&dir, &base);
        let first = append_one(&mut journal);
        let second = append_one(&mut journal);
        let expected = Checkpoint::from_state(journal.state());
        let p2 = dir.0.join(file_name(second.height));
        let second_bytes = fs::read(&p2).unwrap();
        fs::remove_file(&p2).unwrap();
        assert!(matches!(BlockJournal::open(&dir.0, &base, expected, second.timestamp, limits()),
            Err(JournalError::Checkpoint)));
        fs::write(&p2, second_bytes).unwrap();
        fs::remove_file(dir.0.join(file_name(first.height))).unwrap();
        assert!(matches!(BlockJournal::open(&dir.0, &base, expected, second.timestamp, limits()),
            Err(JournalError::Gap)));
    }

    #[test]
    fn journal_wrong_checkpoint_and_budgets() {
        let dir = TestDir::new();
        let base = base();
        let mut journal = open(&dir, &base);
        let b = append_one(&mut journal);
        let wrong = Checkpoint { height: b.height, tip: [2; 32] };
        assert!(matches!(BlockJournal::open(&dir.0, &base, wrong, b.timestamp, limits()),
            Err(JournalError::Checkpoint)));
        for bound in [Limits { entries: 0, ..limits() }, Limits { blocks: 0, ..limits() },
                      Limits { bytes: 1, ..limits() }] {
            assert!(matches!(BlockJournal::open(&dir.0, &base, Checkpoint::from_state(&base),
                b.timestamp, bound), Err(JournalError::Limit)));
        }
    }

    #[test]
    fn journal_valid_checksum_is_not_consensus_authority() {
        let dir = TestDir::new();
        let base = base();
        let foreign = ConsensusState::experimental_reference([42; 32], base.timestamp()).unwrap();
        let block = mine(&template(&foreign), &foreign);
        // Well-formed record and valid PoW but the parent is not our trusted tip.
        fs::write(dir.0.join(file_name(block.height)), record(&block).unwrap()).unwrap();
        assert!(matches!(BlockJournal::open(&dir.0, &base, Checkpoint::from_state(&base),
            block.timestamp, limits()), Err(JournalError::Consensus(_))));
    }

    #[test]
    fn journal_append_budget_is_atomic() {
        let dir = TestDir::new();
        let base = base();
        let mut journal = BlockJournal::open(&dir.0, &base, Checkpoint::from_state(&base),
            base.timestamp(), Limits { bytes: 1, ..limits() }).unwrap();
        let b = mine(&template(&base), &base);
        assert!(matches!(journal.append(&b, b.timestamp), Err(JournalError::Limit)));
        assert_eq!(journal.state(), &base);
        assert!(!journal.is_poisoned());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    }

    #[test]
    fn journal_replays_1025_blocks() {
        let dir = TestDir::new();
        let base = base();
        let mut journal = open(&dir, &base);
        // Reuse a laboratory-only output proof while the subsidy is unchanged.
        // Each coinbase identifier is bound to the corresponding block context.
        let reward_template = template(&base).coinbase.unwrap();
        for _ in 0..1025 {
            let s = journal.state();
            let mut t = Block::new(s.height()+1, s.tip(), s.timestamp()+600, s.next_bits());
            t.coinbase = Some(reward_template.clone());
            assert_eq!(reward(t.height), reward(94));
            let b = mine(&t, s);
            journal.append(&b, b.timestamp).unwrap();
        }
        let expected = journal.state().clone();
        assert_eq!(expected.height(), base.height()+1025);
        assert_eq!(expected.issued(), supply_at(expected.height()));
        assert_eq!(expected.ledger().unspent_count(), 1025);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1025);
        drop(journal);
        let restored = BlockJournal::open(&dir.0, &base, Checkpoint::from_state(&expected),
            expected.timestamp(), limits()).unwrap();
        assert_eq!(restored.state(), &expected);
    }
}
