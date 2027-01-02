//! Experimental persistent fork choice, built on the incremental journal.
//! One exclusive writer, trusted local filesystem, same trusted base for all branches.
//! Never modify an active branch or an existing activation marker. Not a node or mainnet.
use crate::chain_block_journal_candidate::{BlockJournal, Checkpoint, Durability, JournalError, Limits};
use novbit_bulletproofs::{
    block::Block,
    block_codec_r1c11a::encode_block,
    consensus::ConsensusState,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const MAGIC: &[u8; 8] = b"NOVBACT1";
const SIZE: usize = 184;
const BODY: usize = SIZE - 32;
const JOURNAL_OVERHEAD: u64 = 44;
static SERIAL: AtomicU64 = AtomicU64::new(0);

/// Persist this value independently of the journal root after a confirmed commit.
/// It detects removal of an acknowledged activation, not deletion beyond this anchor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActivationAnchor {
    pub generation: u64,
    pub digest: [u8; 32],
}
impl ActivationAnchor {
    pub fn from_trusted_base(base: &ConsensusState) -> Self {
        let mut h = Sha256::new();
        h.update(b"NOVBIT-ACTIVATION-BASE-1");
        h.update(base.height().to_le_bytes());
        h.update(base.tip());
        h.update(base.work().to_be_bytes());
        h.update(base.timestamp().to_le_bytes());
        h.update(base.issued().to_le_bytes());
        h.update(base.next_bits().to_le_bytes());
        h.update(base.difficulty_state().window_start().to_le_bytes());
        h.update(base.difficulty_state().window_blocks().to_le_bytes());
        Self { generation: 0, digest: h.finalize().into() }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ForkLimits {
    pub root_entries: u64,
    pub generations: u64,
    pub branch: Limits,
}

#[derive(Debug)]
pub enum ForkError {
    Io(std::io::Error),
    Journal(JournalError),
    Format,
    Limit,
    Gap,
    Anchor,
    InsufficientWork,
    Consensus(&'static str),
    ConcurrentChange,
    Poisoned,
    UnsupportedPlatform,
}
impl From<std::io::Error> for ForkError {
    fn from(error: std::io::Error) -> Self { Self::Io(error) }
}
impl From<JournalError> for ForkError {
    fn from(error: JournalError) -> Self { Self::Journal(error) }
}
type Result<T> = std::result::Result<T, ForkError>;

#[derive(Debug)]
pub struct Activation {
    pub old_tip: [u8; 32],
    pub new_tip: [u8; 32],
    pub old_height: u64,
    pub new_height: u64,
    pub old_work: [u8; 40],
    pub new_work: [u8; 40],
    pub anchor: ActivationAnchor,
    pub durability: Durability,
}

#[derive(Clone, Copy)]
struct Marker {
    generation: u64,
    previous: [u8; 32],
    branch_id: u128,
    height: u64,
    tip: [u8; 32],
    work: [u8; 40],
    issued: u64,
}
impl Marker {
    fn bytes(self) -> [u8; SIZE] {
        let mut out = [0; SIZE];
        out[..8].copy_from_slice(MAGIC);
        out[8..16].copy_from_slice(&self.generation.to_le_bytes());
        out[16..48].copy_from_slice(&self.previous);
        out[48..64].copy_from_slice(&self.branch_id.to_le_bytes());
        out[64..72].copy_from_slice(&self.height.to_le_bytes());
        out[72..104].copy_from_slice(&self.tip);
        out[104..144].copy_from_slice(&self.work);
        out[144..152].copy_from_slice(&self.issued.to_le_bytes());
        let hash: [u8; 32] = Sha256::digest(&out[..BODY]).into();
        out[BODY..].copy_from_slice(&hash);
        out
    }
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIZE || &bytes[..8] != MAGIC { return Err(ForkError::Format); }
        let hash: [u8; 32] = Sha256::digest(&bytes[..BODY]).into();
        if hash.as_slice() != &bytes[BODY..] { return Err(ForkError::Format); }
        Ok(Self {
            generation: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            previous: bytes[16..48].try_into().unwrap(),
            branch_id: u128::from_le_bytes(bytes[48..64].try_into().unwrap()),
            height: u64::from_le_bytes(bytes[64..72].try_into().unwrap()),
            tip: bytes[72..104].try_into().unwrap(),
            work: bytes[104..144].try_into().unwrap(),
            issued: u64::from_le_bytes(bytes[144..152].try_into().unwrap()),
        })
    }
    fn anchor(self) -> ActivationAnchor {
        ActivationAnchor { generation: self.generation, digest: self.bytes()[BODY..].try_into().unwrap() }
    }
    fn matches(self, state: &ConsensusState) -> bool {
        self.height == state.height() && self.tip == state.tip() &&
        self.work == state.work().to_be_bytes() && self.issued == state.issued()
    }
}

fn marker_name(generation: u64) -> String { format!("active-{generation:020}.nvb") }
fn branch_name(id: u128) -> String { format!("branch-{id:032x}") }
fn marker_generation(name: &str) -> Option<u64> {
    let n = name.strip_prefix("active-")?.strip_suffix(".nvb")?;
    if n.len() != 20 || !n.bytes().all(|c| c.is_ascii_digit()) { return None; }
    n.parse().ok()
}
fn branch_id(name: &str) -> Option<u128> {
    let hex = name.strip_prefix("branch-")?;
    if hex.len() != 32 || !hex.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    u128::from_str_radix(hex, 16).ok()
}
fn unique_id() -> u128 {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let mut h = Sha256::new();
    h.update(b"NOVBIT-BRANCH-ID-1");
    h.update(std::process::id().to_le_bytes());
    h.update(time.to_le_bytes());
    h.update(SERIAL.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    let hash: [u8; 32] = h.finalize().into();
    u128::from_le_bytes(hash[..16].try_into().unwrap())
}

fn read_marker(root: &Path, generation: u64) -> Result<Marker> {
    let path = root.join(marker_name(generation));
    if !fs::symlink_metadata(&path)?.file_type().is_file() { return Err(ForkError::Format); }
    let mut data = Vec::with_capacity(SIZE);
    File::open(path)?.take(SIZE as u64 + 1).read_to_end(&mut data)?;
    let marker = Marker::parse(&data)?;
    if marker.generation != generation { return Err(ForkError::Format); }
    Ok(marker)
}

fn scan(root: &Path, limits: ForkLimits) -> Result<(Vec<u64>, u64)> {
    if !fs::symlink_metadata(root)?.file_type().is_dir() { return Err(ForkError::Format); }
    let mut entries = 0u64;
    let mut generations = Vec::new();
    for entry in fs::read_dir(root)? {
        entries = entries.checked_add(1).ok_or(ForkError::Limit)?;
        if entries > limits.root_entries { return Err(ForkError::Limit); }
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(ForkError::Format)?;
        if let Some(g) = marker_generation(name) {
            if g == 0 || !entry.file_type()?.is_file() { return Err(ForkError::Format); }
            if generations.len() as u64 >= limits.generations { return Err(ForkError::Limit); }
            generations.push(g);
        } else if branch_id(name).is_some() {
            if !entry.file_type()?.is_dir() { return Err(ForkError::Format); }
            // Unreferenced branch directories are not active. Preserve them.
        } else if name.starts_with("activation-") && name.ends_with(".pending") {
            if !entry.file_type()?.is_file() { return Err(ForkError::Format); }
        } else {
            return Err(ForkError::Format);
        }
    }
    generations.sort_unstable();
    for (i, &g) in generations.iter().enumerate() {
        if (i as u64).checked_add(1) != Some(g) { return Err(ForkError::Gap); }
    }
    Ok((generations, entries))
}

fn sync_root(root: &Path) -> Result<Durability> {
    #[cfg(unix)]
    { File::open(root)?.sync_all()?; Ok(Durability::FileAndDirectorySynced) }
    #[cfg(windows)]
    { let _ = root; Ok(Durability::FileSyncedOnly) }
    #[cfg(not(any(unix, windows)))]
    { let _ = root; Err(ForkError::UnsupportedPlatform) }
}

/// Immutable committed branches, each from the same trusted base.
/// No activation is considered valid by its marker alone: replay through the
/// actual consensus, compare all committed fields, and require increasing work.
pub struct PersistentForkChoice {
    root: PathBuf,
    base: ConsensusState,
    active: ConsensusState,
    anchor: ActivationAnchor,
    limits: ForkLimits,
    poisoned: bool,
}
impl PersistentForkChoice {
    pub fn open(root: &Path, base: &ConsensusState, trusted: ActivationAnchor,
                now: u64, limits: ForkLimits) -> Result<Self> {
        if !cfg!(any(unix, windows)) { return Err(ForkError::UnsupportedPlatform); }
        let (generations, _) = scan(root, limits)?;
        let mut anchor = ActivationAnchor::from_trusted_base(base);
        let mut active = base.clone();
        let mut trusted_seen = trusted == anchor;
        if trusted.generation == 0 && !trusted_seen { return Err(ForkError::Anchor); }
        for g in generations {
            let marker = read_marker(root, g)?;
            if marker.previous != anchor.digest { return Err(ForkError::Anchor); }
            let branch = BlockJournal::open(&root.join(branch_name(marker.branch_id)), base,
                Checkpoint { height: marker.height, tip: marker.tip }, now, limits.branch)?;
            let s = branch.state();
            if !marker.matches(s) { return Err(ForkError::Format); }
            if s.work() <= active.work() { return Err(ForkError::InsufficientWork); }
            active = s.clone();
            anchor = marker.anchor();
            if g == trusted.generation {
                if anchor != trusted { return Err(ForkError::Anchor); }
                trusted_seen = true;
            }
        }
        if !trusted_seen { return Err(ForkError::Anchor); }
        Ok(Self { root: root.to_path_buf(), base: base.clone(), active, anchor,
            limits, poisoned: false })
    }

    /// Refuse to serve potentially stale state after a failed publication.
    pub fn state(&self) -> Result<&ConsensusState> {
        if self.poisoned { Err(ForkError::Poisoned) } else { Ok(&self.active) }
    }
    pub fn anchor(&self) -> Result<ActivationAnchor> {
        self.state()?;
        Ok(self.anchor)
    }
    pub fn is_poisoned(&self) -> bool { self.poisoned }

    /// Accept a COMPLETE candidate branch from the trusted base, not only its suffix.
    /// The caller bounds incoming data before constructing this slice.
    /// Validation and strict work comparison occur before any filesystem mutation.
    pub fn consider_branch(&mut self, blocks: &[Block], now: u64) -> Result<Activation> {
        if self.poisoned { return Err(ForkError::Poisoned); }
        let n = u64::try_from(blocks.len()).map_err(|_| ForkError::Limit)?;
        if n > self.limits.branch.blocks ||
           n.checked_add(1).ok_or(ForkError::Limit)? > self.limits.branch.entries {
            return Err(ForkError::Limit);
        }
        let mut candidate = self.base.clone();
        let mut bytes = 0u64;
        for b in blocks {
            candidate.apply_block(b, now).map_err(ForkError::Consensus)?;
            let encoded = encode_block(b).map_err(|_| ForkError::Format)?;
            bytes = bytes.checked_add(encoded.len() as u64).and_then(|v| v.checked_add(JOURNAL_OVERHEAD))
                .ok_or(ForkError::Limit)?;
            if bytes > self.limits.branch.bytes { return Err(ForkError::Limit); }
        }
        if candidate.work() <= self.active.work() { return Err(ForkError::InsufficientWork); }
        let next = self.anchor.generation.checked_add(1).ok_or(ForkError::Limit)?;
        if next > self.limits.generations { return Err(ForkError::Limit); }
        let (generations, entries) = scan(&self.root, self.limits)?;
        if generations.last().copied().unwrap_or(0) != self.anchor.generation ||
           (self.anchor.generation > 0 &&
            read_marker(&self.root, self.anchor.generation)?.anchor() != self.anchor) {
            self.poisoned = true;
            return Err(ForkError::ConcurrentChange);
        }
        // branch directory + pending marker + committed marker may coexist.
        if entries.checked_add(3).ok_or(ForkError::Limit)? > self.limits.root_entries {
            return Err(ForkError::Limit);
        }
        // Any subsequent error may leave a partially prepared branch or a
        // committed marker. Do not retry on this instance; reopen from the anchor.
        self.poisoned = true;
        let marker = Marker { generation: next, previous: self.anchor.digest,
            branch_id: unique_id(), height: candidate.height(), tip: candidate.tip(),
            work: candidate.work().to_be_bytes(), issued: candidate.issued() };
        let dir = self.root.join(branch_name(marker.branch_id));
        fs::create_dir(&dir)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.branch_created");
        let mut branch = BlockJournal::open(&dir, &self.base, Checkpoint::from_state(&self.base),
            now, self.limits.branch)?;
        for block in blocks {
            branch.append(block, now)?;
            #[cfg(test)]
            crate::crash_lab_candidate::hit("fork.block_published");
        }
        if branch.state() != &candidate { return Err(ForkError::Format); }
        drop(branch);
        let verified = BlockJournal::open(&dir, &self.base, Checkpoint::from_state(&candidate),
            now, self.limits.branch)?;
        if verified.state() != &candidate { return Err(ForkError::Format); }
        drop(verified);
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.branch_verified");
        // Persist the directory entry of the fully written branch BEFORE activation.
        sync_root(&self.root)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.branch_root_synced");
        let pending = self.root.join(format!("activation-{next:020}-{:032x}.pending", marker.branch_id));
        let committed = self.root.join(marker_name(next));
        let mut file = OpenOptions::new().write(true).create_new(true).open(&pending)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.marker_open");
        #[cfg(test)]
        if crate::crash_lab_candidate::armed("fork.marker_partial") {
            file.write_all(&marker.bytes()[..marker.bytes().len()/2])?;
            crate::crash_lab_candidate::hit("fork.marker_partial");
        }
        file.write_all(&marker.bytes())?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.marker_written");
        file.sync_all()?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.marker_synced");
        drop(file);
        fs::hard_link(&pending, &committed)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.marker_linked");
        sync_root(&self.root)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.marker_dir_synced");
        fs::remove_file(pending)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.marker_removed");
        let durability = sync_root(&self.root)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("fork.final_sync");
        let result = Activation {
            old_tip: self.active.tip(), new_tip: candidate.tip(),
            old_height: self.active.height(), new_height: candidate.height(),
            old_work: self.active.work().to_be_bytes(), new_work: candidate.work().to_be_bytes(),
            anchor: marker.anchor(), durability,
        };
        self.active = candidate;
        self.anchor = result.anchor;
        self.poisoned = false;
        Ok(result)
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
    use std::{sync::atomic::AtomicBool, time::Duration};

    const NOW: u64 = 10_000_000;
    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("novbit-fork-{:032x}", unique_id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    fn base() -> ConsensusState { ConsensusState::experimental_reference([93; 32], 100_000).unwrap() }
    fn limits() -> ForkLimits {
        ForkLimits { root_entries: 64, generations: 16,
            branch: Limits { entries: 128, blocks: 64, bytes: 16 * 1024 * 1024 } }
    }
    fn open(dir: &Dir, base: &ConsensusState) -> PersistentForkChoice {
        PersistentForkChoice::open(&dir.0, base, ActivationAnchor::from_trusted_base(base), NOW, limits()).unwrap()
    }
    fn chain(base: &ConsensusState, count: usize, spacing: u64) -> (Vec<Block>, ConsensusState) {
        let mut state = base.clone();
        let key = generate_key();
        let blind = random_blinding();
        let mut blocks = Vec::new();
        for _ in 0..count {
            let mut b = Block::new(state.height()+1, state.tip(), state.timestamp()+spacing, state.next_bits());
            b.coinbase = Some(Coinbase {
                id: [0; 32],
                output: create_output(public_key(&key), reward(b.height), &blind).unwrap(),
                range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(b.height), &blind)]).unwrap(),
                blinding: blind.to_bytes(),
            });
            let mined = mine_for_consensus(&b, &state, MiningConfig {
                max_attempts: 1_000_000, max_duration: Duration::from_secs(30),
            }, &AtomicBool::new(false)).unwrap().block.expect("test mining budget");
            state.apply_block(&mined, NOW).unwrap();
            blocks.push(mined);
        }
        (blocks, state)
    }

    #[test]
    fn fork_reorganization_persisted_and_old_branch_retained() {
        let dir = Dir::new();
        let b = base();
        let (first, s1) = chain(&b, 1, 600);
        let (second, s2) = chain(&b, 2, 600);
        let mut f = open(&dir, &b);
        let a1 = f.consider_branch(&first, NOW).unwrap();
        let m1 = read_marker(&dir.0, 1).unwrap();
        let old_dir = dir.0.join(branch_name(m1.branch_id));
        let old_marker = fs::read(dir.0.join(marker_name(1))).unwrap();
        assert_eq!(f.state().unwrap(), &s1);
        let a2 = f.consider_branch(&second, NOW).unwrap();
        assert_eq!(a2.old_tip, s1.tip());
        assert_eq!(a2.new_tip, s2.tip());
        assert_eq!(f.state().unwrap(), &s2);
        assert!(old_dir.is_dir());
        assert_eq!(fs::read(dir.0.join(marker_name(1))).unwrap(), old_marker);
        drop(f);
        let recovered = PersistentForkChoice::open(&dir.0, &b, a1.anchor, NOW, limits()).unwrap();
        assert_eq!(recovered.anchor().unwrap(), a2.anchor);
        assert_eq!(recovered.state().unwrap(), &s2);
        assert_eq!(recovered.state().unwrap().issued(), supply_at(s2.height()));
    }

    #[test]
    fn fork_shorter_but_more_work_wins() {
        let dir = Dir::new();
        let b = base();
        let (long, ls) = chain(&b, 12, 600);
        let (short, ss) = chain(&b, 11, 1);
        assert!(ss.height() < ls.height());
        assert!(ss.work() > ls.work());
        let mut f = open(&dir, &b);
        f.consider_branch(&long, NOW).unwrap();
        let result = f.consider_branch(&short, NOW).unwrap();
        assert_eq!(result.new_height, ss.height());
        assert_eq!(f.state().unwrap(), &ss);
        assert!(matches!(f.consider_branch(&long, NOW), Err(ForkError::InsufficientWork)));
        assert_eq!(open(&dir, &b).state().unwrap(), &ss);
    }

    #[test]
    fn fork_equal_or_less_work_no_disk_mutation() {
        let dir = Dir::new();
        let b = base();
        let (winner, s) = chain(&b, 2, 600);
        let (tie, _) = chain(&b, 2, 600);
        let (weak, _) = chain(&b, 1, 600);
        let mut f = open(&dir, &b);
        let a = f.consider_branch(&winner, NOW).unwrap().anchor;
        let entries = fs::read_dir(&dir.0).unwrap().count();
        for branch in [&tie[..], &weak[..], &[][..]] {
            assert!(matches!(f.consider_branch(branch, NOW), Err(ForkError::InsufficientWork)));
            assert_eq!(f.state().unwrap(), &s);
            assert_eq!(f.anchor().unwrap(), a);
            assert_eq!(fs::read_dir(&dir.0).unwrap().count(), entries);
        }
    }

    #[test]
    fn fork_invalid_branch_no_disk_mutation() {
        let dir = Dir::new();
        let b = base();
        let (mut blocks, _) = chain(&b, 1, 600);
        blocks[0].previous = [55; 32];
        let mut f = open(&dir, &b);
        assert!(matches!(f.consider_branch(&blocks, NOW), Err(ForkError::Consensus(_))));
        assert_eq!(f.state().unwrap(), &b);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    }

    #[test]
    fn fork_pending_and_orphan_do_not_activate() {
        let dir = Dir::new();
        let b = base();
        let (blocks, s) = chain(&b, 1, 600);
        let mut f = open(&dir, &b);
        let a = f.consider_branch(&blocks, NOW).unwrap().anchor;
        fs::create_dir(dir.0.join(branch_name(999))).unwrap();
        fs::write(dir.0.join("activation-abandoned.pending"), b"incomplete").unwrap();
        let recovered = PersistentForkChoice::open(&dir.0, &b, a, NOW, limits()).unwrap();
        assert_eq!(recovered.state().unwrap(), &s);
        assert_eq!(recovered.anchor().unwrap(), a);
    }

    #[test]
    fn fork_missing_acknowledged_activation_fails() {
        let dir = Dir::new();
        let b = base();
        let (blocks, _) = chain(&b, 1, 600);
        let mut f = open(&dir, &b);
        let a = f.consider_branch(&blocks, NOW).unwrap().anchor;
        fs::remove_file(dir.0.join(marker_name(1))).unwrap();
        assert!(matches!(PersistentForkChoice::open(&dir.0, &b, a, NOW, limits()), Err(ForkError::Anchor)));
    }

    #[test]
    fn fork_corrupt_marker_or_missing_branch_fails_closed() {
        let dir = Dir::new();
        let b = base();
        let (blocks, _) = chain(&b, 1, 600);
        let mut f = open(&dir, &b);
        let a = f.consider_branch(&blocks, NOW).unwrap().anchor;
        let m = read_marker(&dir.0, 1).unwrap();
        let path = dir.0.join(marker_name(1));
        let original = fs::read(&path).unwrap();
        let mut corrupt = original.clone();
        corrupt[70] ^= 1;
        fs::write(&path, corrupt).unwrap();
        assert!(matches!(PersistentForkChoice::open(&dir.0, &b, a, NOW, limits()), Err(ForkError::Format)));
        fs::write(&path, original).unwrap();
        fs::remove_dir_all(dir.0.join(branch_name(m.branch_id))).unwrap();
        assert!(PersistentForkChoice::open(&dir.0, &b, a, NOW, limits()).is_err());
    }

    #[test]
    fn fork_stale_writer_is_poisoned() {
        let dir = Dir::new();
        let b = base();
        let (first, _) = chain(&b, 1, 600);
        let (second, _) = chain(&b, 2, 600);
        let mut a = open(&dir, &b);
        let mut stale = open(&dir, &b);
        a.consider_branch(&first, NOW).unwrap();
        let before = fs::read(dir.0.join(marker_name(1))).unwrap();
        assert!(matches!(stale.consider_branch(&second, NOW), Err(ForkError::ConcurrentChange)));
        assert!(stale.is_poisoned());
        assert!(matches!(stale.state(), Err(ForkError::Poisoned)));
        assert_eq!(fs::read(dir.0.join(marker_name(1))).unwrap(), before);
    }

    #[test]
    fn fork_marker_checksum_does_not_authorize_false_work() {
        let dir = Dir::new();
        let b = base();
        let (blocks, _) = chain(&b, 1, 600);
        let mut f = open(&dir, &b);
        f.consider_branch(&blocks, NOW).unwrap();
        let mut marker = read_marker(&dir.0, 1).unwrap();
        marker.work[0] ^= 1;
        // Recompute valid checksum: the canonical replay must still reject it.
        fs::write(dir.0.join(marker_name(1)), marker.bytes()).unwrap();
        assert!(matches!(PersistentForkChoice::open(&dir.0, &b,
            ActivationAnchor::from_trusted_base(&b), NOW, limits()), Err(ForkError::Format)));
    }
}
