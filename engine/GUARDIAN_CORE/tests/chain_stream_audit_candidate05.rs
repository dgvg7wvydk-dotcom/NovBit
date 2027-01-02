//! Consolidation 05: Claude audit 04 protections kept; F04 findings turned into regression tests.
//! Real mined blocks, real files. obs01 intentionally reproduces a remaining limitation.
//! The original unmodified audit 04 remains in the accompanying Claude ZIP.
#![cfg(any(unix, windows))]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use novbit_bulletproofs::block::{Block, Coinbase};
use novbit_bulletproofs::consensus::{valid_work, ConsensusState};
use novbit_bulletproofs::crypto::{create_output, generate_key, public_key, random_blinding};
use novbit_bulletproofs::money::reward;
use novbit_core_bridge::chain_block_journal_candidate::Checkpoint;
use novbit_core_bridge::chain_stream_candidate::{
    publish_snapshot_checked, recover_snapshot_checked, recover_snapshot_checked_expected, SnapshotLimits, StreamError,
};

const NOW: u64 = u64::MAX / 2;
const N: usize = 4;

fn base() -> ConsensusState { ConsensusState::experimental_reference([94; 32], 100_000).unwrap() }

fn mine_next(state: &ConsensusState) -> Block {
    let mut block = Block::new(state.height() + 1, state.tip(), state.timestamp() + 600, state.next_bits());
    let key = generate_key();
    let blind = random_blinding();
    block.coinbase = Some(Coinbase { id: [0; 32], output: create_output(public_key(&key), reward(block.height), &blind).unwrap(),
                                     range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
                                     blinding: blind.to_bytes() });
    block.seal().unwrap();
    for nonce in 0..10_000_000u64 {
        block.nonce = nonce;
        block.hash = block.calculate_hash().unwrap();
        if valid_work(&block.hash, block.bits) { return block; }
    }
    panic!("mining limit");
}

struct Chain { blocks: Vec<Block>, states: Vec<ConsensusState> }   // states[i] = after i blocks
fn chain() -> &'static Chain {
    static C: OnceLock<Chain> = OnceLock::new();
    C.get_or_init(|| {
        let mut st = base(); let mut blocks = Vec::new(); let mut states = vec![st.clone()];
        for _ in 0..N { let b = mine_next(&st); st.apply_block(&b, b.timestamp).unwrap(); blocks.push(b); states.push(st.clone()); }
        Chain { blocks, states }
    })
}

static SERIAL: AtomicU64 = AtomicU64::new(0);
struct Dir(PathBuf);
impl Dir {
    fn new() -> Self { Self::under(&std::env::temp_dir()) }
    fn under(root: &Path) -> Self {
        let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let d = root.join(format!("novbit-a04-{}-{t}-{}", std::process::id(), SERIAL.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&d).unwrap(); Self(d)
    }
    fn final_path(&self, g: u64) -> PathBuf { self.0.join(format!("snapshot-{g:020}.novb")) }
    fn pending(&self) -> usize {
        fs::read_dir(&self.0).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".pending")).count()
    }
}
impl Drop for Dir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

fn lim() -> SnapshotLimits { SnapshotLimits { blocks: N as u64, bytes: 16 * 1024 * 1024 } }
fn cp(s: &ConsensusState) -> Checkpoint { Checkpoint::from_state(s) }
fn publish(d: &Dir, g: u64, k: usize) -> Result<ConsensusState, StreamError> {
    let c = chain();
    publish_snapshot_checked(&d.0, g, &base(), &c.blocks[..k], NOW, lim(), cp(&c.states[k])).map(|p| p.state)
}
fn recover(d: &Dir, g: u64, anchor: &ConsensusState, l: SnapshotLimits) -> Result<ConsensusState, StreamError> {
    recover_snapshot_checked(&d.0, g, &base(), NOW, l, cp(anchor))
}

// ---------------------------------------------------------------- on-disk corruption
#[test]
fn x01_every_byte_flip_of_published_file_refused() {
    let d = Dir::new(); let c = chain();
    publish(&d, 1, N).unwrap();
    let good = fs::read(d.final_path(1)).unwrap();
    for i in 0..good.len() {
        let mut bad = good.clone(); bad[i] ^= 0x01;
        fs::write(d.final_path(1), &bad).unwrap();
        assert!(recover(&d, 1, &c.states[N], lim()).is_err(), "byte {i} flip accepted");
    }
    fs::write(d.final_path(1), &good).unwrap();
    assert_eq!(recover(&d, 1, &c.states[N], lim()).unwrap(), c.states[N]);
}

#[test]
fn x02_every_truncation_and_trailing_data_refused() {
    let d = Dir::new(); let c = chain();
    publish(&d, 1, N).unwrap();
    let good = fs::read(d.final_path(1)).unwrap();
    for cut in 0..good.len() {
        fs::write(d.final_path(1), &good[..cut]).unwrap();
        assert!(recover(&d, 1, &c.states[N], lim()).is_err(), "truncation at {cut} accepted");
    }
    let mut longer = good.clone(); longer.push(0);
    fs::write(d.final_path(1), &longer).unwrap();
    assert_eq!(recover(&d, 1, &c.states[N], lim()), Err(StreamError::Format));
}

// ---------------------------------------------------------------- rollback (F-S1)
#[test]
fn x03_older_valid_snapshot_swapped_in_is_refused_with_current_anchor() {
    let d = Dir::new(); let c = chain();
    publish(&d, 1, 2).unwrap();
    publish(&d, 2, N).unwrap();
    fs::copy(d.final_path(1), d.final_path(2)).unwrap();      // attacker restores an older valid file
    assert_eq!(recover(&d, 2, &c.states[N], lim()), Err(StreamError::Identity));
}

#[test]
fn obs01_rollback_is_only_detected_if_the_anchor_itself_is_current() {
    // Documented limit: with a stale anchor (e.g. restored together with the files), the old state is accepted.
    let d = Dir::new(); let c = chain();
    publish(&d, 1, 2).unwrap();
    publish(&d, 2, N).unwrap();
    fs::copy(d.final_path(1), d.final_path(2)).unwrap();
    assert_eq!(recover(&d, 2, &c.states[2], lim()).unwrap(), c.states[2]);
}

#[test]
fn x04_anchor_inside_chain_accepted_anchor_beyond_end_refused() {
    let d = Dir::new(); let c = chain();
    publish(&d, 1, N).unwrap();
    assert_eq!(recover(&d, 1, &c.states[1], lim()).unwrap(), c.states[N]);
    let beyond = Checkpoint { height: c.states[N].height() + 1, tip: [1; 32] };
    assert_eq!(recover_snapshot_checked(&d.0, 1, &base(), NOW, lim(), beyond), Err(StreamError::Identity));
    assert_eq!(publish_snapshot_checked(&d.0, 2, &base(), &c.blocks, NOW, lim(), beyond).err(), Some(StreamError::Identity));
    assert!(!d.final_path(2).exists());
}

// ---------------------------------------------------------------- budgets
#[test]
fn x05_byte_budget_boundary_exact() {
    let d = Dir::new(); let c = chain();
    publish(&d, 1, N).unwrap();
    let size = fs::metadata(d.final_path(1)).unwrap().len();
    assert_eq!(recover(&d, 1, &c.states[N], SnapshotLimits { bytes: size, ..lim() }).unwrap(), c.states[N]);
    assert_eq!(recover(&d, 1, &c.states[N], SnapshotLimits { bytes: size - 1, ..lim() }), Err(StreamError::Limit));
    // Publication with exactly the needed bytes succeeds, one byte less is refused with no final file.
    let d2 = Dir::new();
    assert!(publish_snapshot_checked(&d2.0, 1, &base(), &c.blocks, NOW, SnapshotLimits { bytes: size, ..lim() }, cp(&c.states[N])).is_ok());
    assert_eq!(publish_snapshot_checked(&d2.0, 2, &base(), &c.blocks, NOW, SnapshotLimits { bytes: size - 1, ..lim() }, cp(&c.states[N])).err(),
               Some(StreamError::Limit));
    assert!(!d2.final_path(2).exists());
}

#[test]
fn x06_block_budget_on_recovery() {
    let d = Dir::new(); let c = chain();
    publish(&d, 1, N).unwrap();
    assert_eq!(recover(&d, 1, &c.states[N], SnapshotLimits { blocks: N as u64 - 1, ..lim() }), Err(StreamError::Limit));
}

// ---------------------------------------------------------------- filesystem objects
#[cfg(unix)]
#[test]
fn x07_symlinks_refused_for_final_file_and_directory() {
    use std::os::unix::fs::symlink;
    let d = Dir::new(); let c = chain();
    let other = Dir::new();
    publish(&other, 1, N).unwrap();
    symlink(other.final_path(1), d.final_path(1)).unwrap();
    assert_eq!(recover(&d, 1, &c.states[N], lim()), Err(StreamError::Format));
    let link_dir = d.0.join("linked_dir");
    symlink(&other.0, &link_dir).unwrap();
    assert_eq!(recover_snapshot_checked(&link_dir, 1, &base(), NOW, lim(), cp(&c.states[N])), Err(StreamError::Format));
    assert_eq!(publish_snapshot_checked(&link_dir, 2, &base(), &c.blocks, NOW, lim(), cp(&c.states[N])).err(), Some(StreamError::Format));
    assert!(!other.final_path(2).exists());
}

#[cfg(unix)]
#[test]
fn x08_published_file_has_single_link_and_no_pending_left() {
    use std::os::unix::fs::MetadataExt;
    let d = Dir::new();
    publish(&d, 1, N).unwrap();
    assert_eq!(fs::metadata(d.final_path(1)).unwrap().nlink(), 1);
    assert_eq!(d.pending(), 0);
}

#[test]
fn x09_missing_directory_and_missing_generation() {
    let c = chain();
    let gone = std::env::temp_dir().join("novbit-a04-does-not-exist-xyz");
    assert_eq!(recover_snapshot_checked(&gone, 1, &base(), NOW, lim(), cp(&c.states[N])), Err(StreamError::Io));
    let d = Dir::new();
    assert_eq!(recover(&d, 7, &c.states[N], lim()), Err(StreamError::Io));
}

// ---------------------------------------------------------------- concurrency
#[test]
fn x10_concurrent_publishers_same_generation_exactly_one_wins_file_valid() {
    let d = Arc::new(Dir::new()); let c = chain();
    let handles: Vec<_> = (0..8).map(|i| {
        let d = Arc::clone(&d);
        std::thread::spawn(move || { let k = if i % 2 == 0 { N } else { 2 }; (k, publish(&d, 1, k)) })
    }).collect();
    let res: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let wins: Vec<_> = res.iter().filter(|(_, r)| r.is_ok()).collect();
    assert_eq!(wins.len(), 1, "{res:?}");
    let k = wins[0].0;
    assert_eq!(recover(&d, 1, &c.states[k], lim()).unwrap(), c.states[k]);
    assert!(res.iter().filter(|(_, r)| r.is_err()).all(|(_, r)| *r == Err(StreamError::GenerationExists)));
    assert_eq!(d.pending(), 0);
}

#[test]
fn x11_concurrent_publishers_distinct_generations_all_succeed() {
    let d = Arc::new(Dir::new()); let c = chain();
    let handles: Vec<_> = (1..=8u64).map(|g| { let d = Arc::clone(&d); std::thread::spawn(move || publish(&d, g, N)) }).collect();
    for h in handles { assert_eq!(h.join().unwrap().unwrap(), c.states[N]); }
    for g in 1..=8 { assert_eq!(recover(&d, g, &c.states[N], lim()).unwrap(), c.states[N]); }
    assert_eq!(d.pending(), 0);
}

// ---------------------------------------------------------------- findings on the API contract
#[test]
fn fix02_existing_generation_is_certain_no_overwrite_and_exact_recovery() {
    // Invert Claude's observation after the F04-1 change.
    let d = Dir::new(); let c = chain();
    publish(&d, 1, 2).unwrap();
    let before = fs::read(d.final_path(1)).unwrap();
    assert_eq!(publish(&d, 1, N), Err(StreamError::GenerationExists));
    assert_eq!(fs::read(d.final_path(1)).unwrap(), before);
    assert_eq!(d.pending(), 0);
    // An old valid snapshot satisfies the old anchor, but it does not
    // satisfy the exact target state independently replayed by the caller.
    assert_eq!(recover(&d, 1, &c.states[1], lim()).unwrap(), c.states[2]);
    assert_eq!(recover_snapshot_checked_expected(&d.0, 1, &base(), NOW, lim(),
        cp(&c.states[1]), &c.states[N]), Err(StreamError::Identity));
    assert_eq!(recover_snapshot_checked_expected(&d.0, 1, &base(), NOW, lim(),
        cp(&c.states[1]), &c.states[2]).unwrap(), c.states[2]);
}

#[test]
fn fix03_failed_duplicate_and_budget_calls_do_not_accumulate_pending() {
    let d = Dir::new(); let c = chain();
    publish(&d, 1, N).unwrap();
    for _ in 0..3 {
        assert_eq!(publish(&d, 1, N), Err(StreamError::GenerationExists));
        assert_eq!(publish_snapshot_checked(&d.0, 2, &base(), &c.blocks, NOW,
            SnapshotLimits { bytes: 64, ..lim() }, cp(&c.states[N])).err(),
            Some(StreamError::Limit));
        assert_eq!(d.pending(), 0);
    }
    assert!(!d.final_path(2).exists());
}

#[test]
fn x15_wrong_anchor_after_writing_cleans_only_own_pending() {
    let d = Dir::new(); let c = chain();
    let foreign = d.0.join("foreign.pending");
    fs::write(&foreign, b"not ours").unwrap();
    let wrong = Checkpoint { height: c.states[2].height(), tip: [42; 32] };
    assert_eq!(publish_snapshot_checked(&d.0, 2, &base(), &c.blocks, NOW, lim(), wrong).err(),
        Some(StreamError::Identity));
    assert_eq!(d.pending(), 1);
    assert_eq!(fs::read(&foreign).unwrap(), b"not ours");
    assert!(!d.final_path(2).exists());
    publish(&d, 2, N).unwrap();
    assert_eq!(d.pending(), 1);
    assert_eq!(fs::read(&foreign).unwrap(), b"not ours");
}

#[test]
fn x16_non_file_generation_is_never_replaced() {
    let d = Dir::new();
    fs::create_dir(d.final_path(1)).unwrap();
    assert_eq!(publish(&d, 1, N), Err(StreamError::GenerationExists));
    assert!(d.final_path(1).is_dir());
    assert_eq!(d.pending(), 0);
}

#[cfg(unix)]
#[test]
fn x17_dangling_symlink_generation_is_never_replaced() {
    use std::os::unix::fs::symlink;
    let d = Dir::new();
    let missing = d.0.join("missing");
    symlink(&missing, d.final_path(1)).unwrap();
    assert_eq!(publish(&d, 1, N), Err(StreamError::GenerationExists));
    assert_eq!(fs::read_link(d.final_path(1)).unwrap(), missing);
    assert_eq!(d.pending(), 0);
}

#[test]
fn x18_invalid_block_does_not_accumulate_pending() {
    let d = Dir::new(); let c = chain();
    let mut bad = c.blocks.clone();
    bad[0].hash = [0; 32];
    assert_eq!(publish_snapshot_checked(&d.0, 1, &base(), &bad, NOW, lim(),
        cp(&base())).err(), Some(StreamError::Consensus));
    assert_eq!(d.pending(), 0);
    assert!(!d.final_path(1).exists());
}

// ---------------------------------------------------------------- real full disk (tmpfs), run explicitly
#[test]
#[ignore]
fn x12_real_full_disk_no_final_file_old_generation_intact() {
    let root = PathBuf::from(std::env::var("NOVBIT_TINY_FS").expect("set NOVBIT_TINY_FS to a small mounted filesystem"));
    let c = chain();
    let d = Dir::under(&root);
    publish(&d, 1, 1).unwrap();
    let before = fs::read(d.final_path(1)).unwrap();
    // fill the filesystem
    let filler = d.0.join("filler");
    { use std::io::Write; let mut f = fs::File::create(&filler).unwrap(); let chunk = vec![0u8; 1024];
      while f.write_all(&chunk).is_ok() {} let _ = f.sync_all(); }
    let r = publish(&d, 2, N);
    assert_eq!(r.err(), Some(StreamError::Io), "full disk must be an Io error");
    assert_eq!(d.pending(), 0, "certain failure must not retain pending");
    assert!(!d.final_path(2).exists());
    assert_eq!(fs::read(d.final_path(1)).unwrap(), before);
    assert_eq!(recover(&d, 1, &c.states[1], lim()).unwrap(), c.states[1]);
    fs::remove_file(&filler).unwrap();
    assert_eq!(publish(&d, 3, N).unwrap(), c.states[N]);   // works again once space is back
}

// ---------------------------------------------------------------- write-side protections (disk usage)
#[test]
fn x13_byte_budget_bounds_what_is_written_to_disk_not_only_the_result() {
    let d = Dir::new(); let c = chain();
    assert_eq!(publish_snapshot_checked(&d.0, 1, &base(), &c.blocks, NOW, SnapshotLimits { bytes: 64, ..lim() }, cp(&c.states[N])).err(),
               Some(StreamError::Limit));
    for e in fs::read_dir(&d.0).unwrap() {
        let e = e.unwrap();
        assert!(e.metadata().unwrap().len() <= 64, "{:?} exceeds the byte budget on disk", e.file_name());
    }
    assert!(!d.final_path(1).exists());
    assert_eq!(d.pending(), 0);
}

#[test]
fn x14_impossible_anchor_refused_before_any_file_is_created() {
    let d = Dir::new(); let c = chain();
    let beyond = Checkpoint { height: c.states[N].height() + 1, tip: [1; 32] };
    assert_eq!(publish_snapshot_checked(&d.0, 1, &base(), &c.blocks, NOW, lim(), beyond).err(), Some(StreamError::Identity));
    assert_eq!(fs::read_dir(&d.0).unwrap().count(), 0, "no pending file for a request refused up front");
}
