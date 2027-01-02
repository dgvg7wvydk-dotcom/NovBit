//! Experimental sequential snapshot codec. Not an active-chain database.
use std::io::{Read, Write};
use novbit_bulletproofs::{block::Block, consensus::ConsensusState,
    block_codec_r1c11a::{encode_block, decode_block, MAX_ENCODED_BLOCK}};

const MAGIC: &[u8; 8] = b"NOVBSEQ1";
#[derive(Debug, PartialEq, Eq)]
pub enum StreamError {
    Io, Format, Limit, Codec, Consensus, Identity,
    /// The published generation already exists; this call did not replace it.
    GenerationExists,
    /// Failure before publication; only our own pending-file cleanup failed.
    PendingCleanupFailed,
    /// Publication or directory durability could not be established.
    PublicationUncertain,
    UnsupportedPlatform,
}

fn identity(s: &ConsensusState) -> [u8; 88] {
    let mut b = [0; 88];
    b[..8].copy_from_slice(&s.height().to_le_bytes());
    b[8..40].copy_from_slice(&s.tip());
    b[40..80].copy_from_slice(&s.work().to_be_bytes());
    b[80..88].copy_from_slice(&s.issued().to_le_bytes());
    b
}
fn put(w: &mut impl Write, b: &[u8]) -> Result<(), StreamError> {
    w.write_all(b).map_err(|_| StreamError::Io)
}
fn get(r: &mut impl Read, b: &mut [u8]) -> Result<(), StreamError> {
    r.read_exact(b).map_err(|_| StreamError::Io)
}
/// Writes a candidate stream. Caller must discard partial output on error.
/// No total block-count limit; each record is individually bounded.
pub fn write_snapshot<'a>(w: &mut impl Write, base: &ConsensusState,
    blocks: impl IntoIterator<Item = &'a Block>, now: u64)
    -> Result<ConsensusState, StreamError> {
    let mut state = base.clone();
    put(w, MAGIC)?;
    put(w, &identity(base))?;
    for block in blocks {
        state.apply_block(block, now).map_err(|_| StreamError::Consensus)?;
        let bytes = encode_block(block).map_err(|_| StreamError::Codec)?;
        if bytes.is_empty() || bytes.len() > MAX_ENCODED_BLOCK { return Err(StreamError::Limit); }
        let len = u32::try_from(bytes.len()).map_err(|_| StreamError::Limit)?;
        put(w, &len.to_le_bytes())?;
        put(w, &bytes)?;
    }
    put(w, &0u32.to_le_bytes())?;
    put(w, &identity(&state))?;
    w.flush().map_err(|_| StreamError::Io)?;
    Ok(state)
}
/// Unanchored codec only: verifies validity, NOT freshness. Retained for
/// historical import and audit demonstrations; never use to restore an active node.
pub fn read_snapshot(r: &mut impl Read, base: &ConsensusState, now: u64,
    block_budget: u64) -> Result<ConsensusState, StreamError> {
    read_snapshot_impl(r, base, now, block_budget, None)
}

/// Claude F-S1: require an independently retained checkpoint on the replayed
/// chain. Reject a shorter valid prefix and an alternate hash at this height.
/// This does not detect rollback beyond the independently retained checkpoint.
pub fn read_snapshot_anchored(r: &mut impl Read, base: &ConsensusState, now: u64,
    block_budget: u64, anchor_height: u64, anchor_tip: [u8; 32])
    -> Result<ConsensusState, StreamError> {
    read_snapshot_impl(r, base, now, block_budget, Some((anchor_height, anchor_tip)))
}

fn read_snapshot_impl(r: &mut impl Read, base: &ConsensusState, now: u64,
    block_budget: u64, anchor: Option<(u64, [u8; 32])>)
    -> Result<ConsensusState, StreamError> {
    if let Some((height, tip)) = anchor {
        if height < base.height() || (height == base.height() && tip != base.tip()) {
            return Err(StreamError::Identity);
        }
    }
    let mut anchor_seen = anchor.map_or(true, |(height, _)| height == base.height());
    let mut magic = [0; 8];
    get(r, &mut magic)?;
    if &magic != MAGIC { return Err(StreamError::Format); }
    let mut id = [0; 88];
    get(r, &mut id)?;
    if id != identity(base) { return Err(StreamError::Identity); }
    let mut state = base.clone();
    let mut count = 0u64;
    loop {
        let mut len = [0; 4];
        get(r, &mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        if len == 0 { break; }
        if len > MAX_ENCODED_BLOCK || count >= block_budget { return Err(StreamError::Limit); }
        let mut bytes = vec![0; len];
        get(r, &mut bytes)?;
        let block = decode_block(&bytes).map_err(|_| StreamError::Codec)?;
        state.apply_block(&block, now).map_err(|_| StreamError::Consensus)?;
        if let Some((height, tip)) = anchor {
            if state.height() == height {
                if state.tip() != tip { return Err(StreamError::Identity); }
                anchor_seen = true;
            }
        }
        count += 1;
    }
    get(r, &mut id)?;
    if id != identity(&state) { return Err(StreamError::Identity); }
    let mut trailing = [0; 1];
    if r.read(&mut trailing).map_err(|_| StreamError::Io)? != 0 { return Err(StreamError::Format); }
    if !anchor_seen { return Err(StreamError::Identity); }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_roundtrip_and_corruption() {
        let base = ConsensusState::experimental_reference([1; 32], 100).unwrap();
        let mut data = Vec::new();
        assert_eq!(write_snapshot(&mut data, &base, [], 100).unwrap(), base);
        assert_eq!(read_snapshot(&mut data.as_slice(), &base, 100, 0).unwrap(), base);
        let mut truncated = data.clone(); truncated.pop();
        assert!(read_snapshot(&mut truncated.as_slice(), &base, 100, 0).is_err());
        let mut corrupt = data.clone(); *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!(read_snapshot(&mut corrupt.as_slice(), &base, 100, 0), Err(StreamError::Identity));
        data.push(0);
        assert_eq!(read_snapshot(&mut data.as_slice(), &base, 100, 0), Err(StreamError::Format));
    }
}

/// Publish an immutable snapshot in an existing, trusted directory.
/// The caller must serialize writers and retain previous generations.
/// A failed call may leave a temporary file or a complete published file.
/// Never treat an error as proof that publication did not happen.
#[cfg(unix)]
pub fn publish_snapshot<'a>(dir: &std::path::Path, generation: u64,
    base: &ConsensusState, blocks: impl IntoIterator<Item = &'a Block>, now: u64)
    -> Result<ConsensusState, StreamError> {
    use std::fs::{self, File, OpenOptions};
    let pending = dir.join(format!("snapshot-{generation:020}.pending"));
    let final_path = dir.join(format!("snapshot-{generation:020}.novb"));
    let directory = File::open(dir).map_err(|_| StreamError::Io)?;
    let mut file = OpenOptions::new().write(true).create_new(true)
        .open(&pending).map_err(|_| StreamError::Io)?;
    let state = write_snapshot(&mut file, base, blocks, now)?;
    file.sync_all().map_err(|_| StreamError::Io)?;
    drop(file);
    // Atomic no-overwrite publication on a filesystem supporting hard links.
    fs::hard_link(&pending, &final_path).map_err(|_| StreamError::Io)?;
    directory.sync_all().map_err(|_| StreamError::Io)?;
    fs::remove_file(&pending).map_err(|_| StreamError::Io)?;
    directory.sync_all().map_err(|_| StreamError::Io)?;
    Ok(state)
}

/// Recover only an explicitly selected published generation. Pending files
/// are never replayed. The caller must establish the expected generation
/// and chain identity independently to prevent rollback.
#[cfg(unix)]
pub fn recover_snapshot(dir: &std::path::Path, generation: u64,
    base: &ConsensusState, now: u64, block_budget: u64)
    -> Result<ConsensusState, StreamError> {
    let path = dir.join(format!("snapshot-{generation:020}.novb"));
    let mut file = std::fs::File::open(path).map_err(|_| StreamError::Io)?;
    read_snapshot(&mut file, base, now, block_budget)
}

#[cfg(all(test, unix))]
mod durable_tests {
    use super::*;
    #[test]
    fn immutable_publication_and_pending_ignored() {
        let dir = std::env::temp_dir().join(format!("novbit-durable-{}-{}",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let base = ConsensusState::experimental_reference([1; 32], 100).unwrap();
        assert_eq!(publish_snapshot(&dir, 1, &base, [], 100).unwrap(), base);
        assert_eq!(recover_snapshot(&dir, 1, &base, 100, 0).unwrap(), base);
        assert!(publish_snapshot(&dir, 1, &base, [], 100).is_err());
        assert_eq!(recover_snapshot(&dir, 1, &base, 100, 0).unwrap(), base);
        assert!(recover_snapshot(&dir, 2, &base, 100, 0).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Bounded, anchored, immutable publication API. Prefer it to the old codec
/// and unanchored Durable 01 helpers. Requires a dedicated trusted directory
/// and logically exclusive writer. Never accepts existing target replacement.
use crate::chain_block_journal_candidate::{Checkpoint, Durability};
use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static SNAPSHOT_SERIAL: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug)]
pub struct SnapshotLimits {
    pub blocks: u64,
    pub bytes: u64,
}

#[derive(Debug)]
pub struct PublishedSnapshot {
    pub state: ConsensusState,
    pub durability: Durability,
}

struct BudgetWriter<W> {
    inner: W,
    remaining: u64,
    exceeded: bool,
}
impl<W: Write> Write for BudgetWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() as u64 > self.remaining {
            self.exceeded = true;
            return Err(std::io::Error::new(std::io::ErrorKind::Other, "snapshot byte budget"));
        }
        let written = self.inner.write(data)?;
        self.remaining -= written as u64;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("snapshot.partial");
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> { self.inner.flush() }
}
fn checked_dir(dir: &Path) -> Result<(), StreamError> {
    if !fs::symlink_metadata(dir).map_err(|_| StreamError::Io)?.file_type().is_dir() {
        return Err(StreamError::Format);
    }
    Ok(())
}
fn sync_snapshot_dir(dir: &Path) -> Result<Durability, StreamError> {
    #[cfg(unix)]
    { File::open(dir).and_then(|d| d.sync_all()).map_err(|_| StreamError::Io)?;
      Ok(Durability::FileAndDirectorySynced) }
    #[cfg(windows)]
    { let _ = dir; Ok(Durability::FileSyncedOnly) }
    #[cfg(not(any(unix, windows)))]
    { let _ = dir; Err(StreamError::UnsupportedPlatform) }
}
// F04-3: protect the final path component at open time on Unix, and
// compare the opened regular file with the previously inspected inode.
// The dedicated, trusted directory assumption still applies to ancestors,
// concurrent file modification, publication and cleanup. Not a sandbox.
fn open_checked_snapshot(path: &Path, before: &fs::Metadata)
    -> Result<(File, fs::Metadata), StreamError> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new().read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path).map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) { StreamError::Format }
                else { StreamError::Io }
            })?
    };
    #[cfg(not(unix))]
    let file = File::open(path).map_err(|_| StreamError::Io)?;
    let opened = file.metadata().map_err(|_| StreamError::Io)?;
    if !opened.file_type().is_file() { return Err(StreamError::Format); }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err(StreamError::Format);
        }
    }
    #[cfg(not(unix))]
    {
        // Defense in depth only. Windows handle identity/reparse-point safety
        // is not established by this check and must be audited separately.
        let _ = before;
        if !fs::symlink_metadata(path).map_err(|_| StreamError::Io)?.file_type().is_file() {
            return Err(StreamError::Format);
        }
    }
    Ok((file, opened))
}

fn checked_read_file(path: &Path, base: &ConsensusState, now: u64,
                     limits: SnapshotLimits, anchor: Checkpoint)
    -> Result<ConsensusState, StreamError> {
    let before = fs::symlink_metadata(path).map_err(|_| StreamError::Io)?;
    if !before.file_type().is_file() { return Err(StreamError::Format); }
    let (file, opened) = open_checked_snapshot(path, &before)?;
    if opened.len() > limits.bytes { return Err(StreamError::Limit); }
    // A trusted directory excludes concurrent modification of open files.
    // The extra byte lets the parser see unexpected trailing data at the budget.
    let mut bounded = file.take(limits.bytes.saturating_add(1));
    read_snapshot_anchored(&mut bounded, base, now, limits.blocks, anchor.height, anchor.tip)
}

// F04-2: only call after this invocation successfully created its own
// unique pending file, and only if publication is known not to have happened.
// A failed cleanup is explicit, rather than misreported as publication.
fn cleanup_known_failure(pending: &Path, original: StreamError) -> StreamError {
    match fs::remove_file(pending) {
        Ok(()) => original,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => original,
        Err(_) => StreamError::PendingCleanupFailed,
    }
}

// Keep the authoritative no-overwrite operation separate from the preflight
// check so a deterministic late-collision regression test exercises it.
fn link_pending_no_overwrite(pending: &Path, final_path: &Path) -> Result<(), StreamError> {
    match fs::hard_link(pending, final_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(cleanup_known_failure(pending, StreamError::GenerationExists))
        }
        // Conservatively retain pending evidence for other filesystem errors.
        Err(_) => Err(StreamError::PublicationUncertain),
    }
}

/// F-S1 + F-S2 + F04: publish only a completely validated snapshot containing
/// the trusted anchor. Old published files and any preexisting pending files
/// are untouched. GenerationExists means this call did not publish (including
/// a concurrent no-overwrite collision). Known pre-publication failures clean
/// only this call's own pending file, or return PendingCleanupFailed.
/// On PublicationUncertain, a complete target and/or a pending file may exist.
/// Compare a recovered state against the independently computed intended
/// state using recover_snapshot_checked_expected. An anchor match alone
/// is insufficient. State equality does not prove which caller published
/// it or that a prior directory sync completed. Never overwrite or guess.
pub fn publish_snapshot_checked(dir: &Path, generation: u64,
    base: &ConsensusState, blocks: &[Block], now: u64,
    limits: SnapshotLimits, anchor: Checkpoint) -> Result<PublishedSnapshot, StreamError> {
    if !cfg!(any(unix, windows)) { return Err(StreamError::UnsupportedPlatform); }
    if blocks.len() as u64 > limits.blocks { return Err(StreamError::Limit); }
    if anchor.height < base.height() || (anchor.height == base.height() && anchor.tip != base.tip()) {
        return Err(StreamError::Identity);
    }
    if anchor.height > base.height().checked_add(blocks.len() as u64).ok_or(StreamError::Limit)? {
        return Err(StreamError::Identity);
    }
    checked_dir(dir)?;
    let final_path = dir.join(format!("snapshot-{generation:020}.novb"));
    // F04-1: fast refusal, including dangling symlinks or other objects.
    // This is only an optimization: the no-overwrite hard_link below is
    // authoritative even if a concurrent publisher wins after this check.
    match fs::symlink_metadata(&final_path) {
        Ok(_) => return Err(StreamError::GenerationExists),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(StreamError::Io),
    }
    let serial = SNAPSHOT_SERIAL.fetch_add(1, Ordering::Relaxed);
    let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default().as_nanos();
    let pending = dir.join(format!("snapshot-{generation:020}-{}-{time}-{serial}.pending", std::process::id()));
    let file = OpenOptions::new().write(true).create_new(true).open(&pending)
        .map_err(|_| StreamError::Io)?;
    #[cfg(test)]
    crate::crash_lab_candidate::hit("snapshot.open");
    // The file handle is dropped before cleanup, including on early return
    // from this closure (required on Windows). No other file is touched.
    let prepared = (|| -> Result<ConsensusState, StreamError> {
        let mut writer = BudgetWriter { inner: file, remaining: limits.bytes, exceeded: false };
        let written_state = match write_snapshot(&mut writer, base, blocks.iter(), now) {
            Ok(s) => s,
            Err(_) if writer.exceeded => return Err(StreamError::Limit),
            Err(e) => return Err(e),
        };
        #[cfg(test)]
        crate::crash_lab_candidate::hit("snapshot.written");
        writer.inner.sync_all().map_err(|_| StreamError::Io)?;
        #[cfg(test)]
        crate::crash_lab_candidate::hit("snapshot.file_synced");
        drop(writer);
        let verified = checked_read_file(&pending, base, now, limits, anchor)?;
        if verified != written_state { return Err(StreamError::Identity); }
        Ok(verified)
    })();
    let verified = match prepared {
        Ok(s) => s,
        Err(e) => return Err(cleanup_known_failure(&pending, e)),
    };
    // No overwrite, no rename fallback. An existing generation is a
    // certain non-publication even when the collision happens in this call.
    #[cfg(test)]
    crate::crash_lab_candidate::hit("snapshot.verified");
    link_pending_no_overwrite(&pending, &final_path)?;
    #[cfg(test)]
    crate::crash_lab_candidate::hit("snapshot.linked");
    sync_snapshot_dir(dir).map_err(|_| StreamError::PublicationUncertain)?;
    #[cfg(test)]
    crate::crash_lab_candidate::hit("snapshot.dir_synced");
    fs::remove_file(&pending).map_err(|_| StreamError::PublicationUncertain)?;
    #[cfg(test)]
    crate::crash_lab_candidate::hit("snapshot.pending_removed");
    let durability = sync_snapshot_dir(dir).map_err(|_| StreamError::PublicationUncertain)?;
    #[cfg(test)]
    crate::crash_lab_candidate::hit("snapshot.final_sync");
    Ok(PublishedSnapshot { state: verified, durability })
}

/// Recover a specific published generation; validity and expected ancestry
/// are both checked. Never guess a generation or fall back on failure.
pub fn recover_snapshot_checked(dir: &Path, generation: u64, base: &ConsensusState,
    now: u64, limits: SnapshotLimits, anchor: Checkpoint) -> Result<ConsensusState, StreamError> {
    checked_dir(dir)?;
    let path = dir.join(format!("snapshot-{generation:020}.novb"));
    checked_read_file(&path, base, now, limits, anchor)
}


/// Recover a specific checked generation and require equality with a caller's
/// independently replayed intended state (not just ancestry). This can reconcile
/// logical state after uncertain publication; it is not proof of durable sync,
/// or proof that this invocation rather than a concurrent caller published it.
pub fn recover_snapshot_checked_expected(dir: &Path, generation: u64,
    base: &ConsensusState, now: u64, limits: SnapshotLimits, anchor: Checkpoint,
    expected: &ConsensusState) -> Result<ConsensusState, StreamError> {
    let recovered = recover_snapshot_checked(dir, generation, base, now, limits, anchor)?;
    if &recovered != expected { return Err(StreamError::Identity); }
    Ok(recovered)
}

#[cfg(all(test, unix))]
mod f04_open_race_tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .unwrap().as_nanos();
            let serial = SNAPSHOT_SERIAL.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("novbit-f04-{time}-{}-{serial}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    #[test]
    fn symlink_inserted_after_metadata_refused_at_open() {
        let d = Dir::new();
        let path = d.0.join("file");
        let retained = d.0.join("retained");
        fs::write(&path, b"snapshot").unwrap();
        let before = fs::symlink_metadata(&path).unwrap();
        fs::rename(&path, &retained).unwrap();
        symlink(&retained, &path).unwrap();
        assert_eq!(open_checked_snapshot(&path, &before).err(), Some(StreamError::Format));
    }
    #[test]
    fn replacement_regular_inode_after_metadata_refused_at_open() {
        let d = Dir::new();
        let path = d.0.join("file");
        fs::write(&path, b"snapshot").unwrap();
        let before = fs::symlink_metadata(&path).unwrap();
        fs::rename(&path, d.0.join("retained")).unwrap();
        fs::write(&path, b"snapshot").unwrap();
        assert_eq!(open_checked_snapshot(&path, &before).err(), Some(StreamError::Format));
    }
}


#[cfg(test)]
mod f04_budget_regression {
    use super::*;
    #[test]
    fn oversized_request_never_reaches_inner_writer_even_when_pending_would_be_cleaned() {
        // Crucial: checking on-disk files after cleanup is vacuous for the
        // write-budget mutation. Check the actual inner writer before cleanup.
        let mut writer = BudgetWriter { inner: Vec::<u8>::new(), remaining: 16, exceeded: false };
        writer.write_all(&[1; 8]).unwrap();
        assert!(writer.write_all(&[2; 9]).is_err());
        assert_eq!(writer.inner.as_slice(), &[1; 8]);
        assert_eq!(writer.remaining, 8);
        assert!(writer.exceeded);
        assert!(writer.write_all(&[3; 8]).is_ok());
        assert_eq!(writer.inner.len(), 16);
        assert!(writer.write_all(&[4]).is_err());
        assert_eq!(writer.inner.len(), 16);
    }
}

#[cfg(all(test, any(unix, windows)))]
mod f04_publication_collision_regression {
    use super::*;
    #[test]
    fn collision_after_preflight_does_not_replace_target_and_cleans_only_own_file() {
        let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos();
        let serial = SNAPSHOT_SERIAL.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("novbit-late-collision-{time}-{}-{serial}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        struct Dir(std::path::PathBuf);
        impl Drop for Dir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
        let _dir = Dir(dir.clone());
        let target = dir.join("target.novb");
        let pending = dir.join("own.pending");
        let foreign = dir.join("foreign.pending");
        assert!(!target.exists()); // preflight would have passed
        fs::write(&pending, b"new").unwrap();
        fs::write(&foreign, b"foreign").unwrap();
        fs::write(&target, b"old").unwrap(); // competing publisher
        assert_eq!(link_pending_no_overwrite(&pending, &target), Err(StreamError::GenerationExists));
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign");
        assert!(!pending.exists());
    }
}
