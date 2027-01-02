//! Claude — independent audit of chain_stream_candidate (sequential storage).
//! Every block is a real mined block, replayed through ConsensusState::apply_block.
//! test_vuln_* tests PASS when a weakness is reproduced: they are not protections.

use std::io::{self, Write};
use std::sync::OnceLock;

use novbit_bulletproofs::block::{Block, Coinbase};
use novbit_bulletproofs::block_codec_r1c11a::{encode_block, MAX_ENCODED_BLOCK};
use novbit_bulletproofs::consensus::{valid_work, ConsensusState};
use novbit_bulletproofs::crypto::{create_output, generate_key, public_key, random_blinding};
use novbit_bulletproofs::difficulty::{Target256, Work320};
use novbit_bulletproofs::money::{reward, supply_at, MAX_SUPPLY};
use novbit_core_bridge::chain_stream_candidate::{read_snapshot, write_snapshot, StreamError};

const BLOCKS: usize = 1100;   // more than the old 1 024-block limit
const NOW: u64 = u64::MAX / 2;

fn base() -> ConsensusState {
    ConsensusState::experimental_reference([93; 32], 100_000).unwrap()
}

fn mine_next(state: &ConsensusState) -> Block {
    let mut block = Block::new(state.height() + 1, state.tip(), state.timestamp() + 600, state.next_bits());
    let key = generate_key();
    let blind = random_blinding();
    block.coinbase = Some(Coinbase {
        id: [0; 32],
        output: create_output(public_key(&key), reward(block.height), &blind).unwrap(),
        range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(block.height), &blind)]).unwrap(),
        blinding: blind.to_bytes(),
    });
    block.seal().unwrap();
    for nonce in 0..10_000_000u64 {
        block.nonce = nonce;
        block.hash = block.calculate_hash().unwrap();
        if valid_work(&block.hash, block.bits) { return block; }
    }
    panic!("mining limit");
}

struct Fixture { blocks: Vec<Block>, stream: Vec<u8>, end: ConsensusState, offsets: Vec<usize> }

// Full 1 100-block chain for the >1 024 tests; a 3-block chain for the
// exhaustive corruption/truncation sweeps (each case is a full replay).
const SMALL: usize = 3;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| build(BLOCKS))
}

fn small() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| build(SMALL))
}

fn build(count: usize) -> Fixture {
    {
        let mut state = base();
        let mut blocks = Vec::with_capacity(count);
        for _ in 0..count {
            let b = mine_next(&state);
            state.apply_block(&b, b.timestamp).unwrap();
            blocks.push(b);
        }
        let mut stream = Vec::new();
        let end = write_snapshot(&mut stream, &base(), blocks.iter(), NOW).unwrap();
        assert_eq!(end, state);
        // Record offsets: magic 8 + identity 88, then [len u32 | bytes]...
        let mut offsets = Vec::new();
        let mut at = 96;
        for b in &blocks {
            offsets.push(at);
            at += 4 + encode_block(b).unwrap().len();
        }
        offsets.push(at);           // terminator position
        assert_eq!(at + 4 + 88, stream.len());
        Fixture { blocks, stream, end, offsets }
    }
}

fn identity(s: &ConsensusState) -> [u8; 88] {
    let mut b = [0; 88];
    b[..8].copy_from_slice(&s.height().to_le_bytes());
    b[8..40].copy_from_slice(&s.tip());
    b[40..80].copy_from_slice(&s.work().to_be_bytes());
    b[80..88].copy_from_slice(&s.issued().to_le_bytes());
    b
}

#[test]
fn audit_more_than_1024_blocks_roundtrip_supply_and_work() {
    let f = fixture();
    let st = read_snapshot(&mut f.stream.as_slice(), &base(), NOW, BLOCKS as u64).unwrap();
    assert_eq!(st, f.end);
    assert_eq!(st.height(), 93 + BLOCKS as u64);
    assert_eq!(st.issued(), supply_at(st.height()));
    assert!(st.issued() <= MAX_SUPPLY);
    let mut work = Work320::ZERO;
    for b in &f.blocks {
        work = work.checked_add(Target256::from_compact(b.bits).unwrap().work().unwrap()).unwrap();
    }
    assert_eq!(st.work(), work);
    assert_eq!(st.ledger().unspent_count(), BLOCKS);
}

#[test]
fn audit_block_budget_is_enforced() {
    let f = fixture();
    assert_eq!(read_snapshot(&mut f.stream.as_slice(), &base(), NOW, BLOCKS as u64 - 1), Err(StreamError::Limit));
}

#[test]
fn audit_wrong_base_refused() {
    let f = fixture();
    let other = ConsensusState::experimental_reference([94; 32], 100_000).unwrap();
    assert_eq!(read_snapshot(&mut f.stream.as_slice(), &other, NOW, BLOCKS as u64), Err(StreamError::Identity));
}

#[test]
fn audit_every_truncation_is_refused() {
    // Exhaustive on the 3-block chain: every possible length is refused.
    let f = small();
    let n = f.stream.len();
    for cut in 0..n {
        let r = read_snapshot(&mut &f.stream[..cut], &base(), NOW, SMALL as u64);
        assert!(r.is_err(), "truncation at {cut}/{n} accepted");
    }
}

#[test]
fn audit_truncation_sampled_on_1100_blocks() {
    let f = fixture();
    let n = f.stream.len();
    for cut in [0, 50, 96, 100, f.offsets[1], f.offsets[1024], f.offsets[1025] + 2, n / 2, n - 89, n - 1] {
        assert!(read_snapshot(&mut &f.stream[..cut], &base(), NOW, BLOCKS as u64).is_err(), "cut {cut}");
    }
}

#[test]
fn audit_every_byte_flip_is_refused() {
    // Exhaustive on the 3-block chain: flipping any byte is refused.
    let f = small();
    let n = f.stream.len();
    for pos in 0..n {
        let mut s = f.stream.clone();
        s[pos] ^= 0x20;
        let r = read_snapshot(&mut s.as_slice(), &base(), NOW, SMALL as u64);
        assert!(r.is_err(), "corruption at {pos}/{n} accepted");
    }
}

#[test]
fn audit_oversized_record_refused_before_allocation() {
    let f = fixture();
    for len in [MAX_ENCODED_BLOCK as u32 + 1, u32::MAX] {
        let mut s = f.stream[..f.offsets[0]].to_vec();
        s.extend_from_slice(&len.to_le_bytes());
        // No payload follows: a Limit error proves no read/alloc of `len` bytes.
        assert_eq!(read_snapshot(&mut s.as_slice(), &base(), NOW, BLOCKS as u64), Err(StreamError::Limit));
    }
}

#[test]
fn audit_reordered_or_duplicated_records_refused() {
    let f = fixture();
    let rec = |i: usize| f.stream[f.offsets[i]..f.offsets[i + 1]].to_vec();
    let head = f.stream[..f.offsets[0]].to_vec();
    let tail_from = |i: usize| f.stream[f.offsets[i]..].to_vec();
    let mut swapped = head.clone(); swapped.extend(rec(1)); swapped.extend(rec(0)); swapped.extend(tail_from(2));
    assert_eq!(read_snapshot(&mut swapped.as_slice(), &base(), NOW, BLOCKS as u64), Err(StreamError::Consensus));
    let mut dup = head.clone(); dup.extend(rec(0)); dup.extend(rec(0)); dup.extend(tail_from(1));
    assert_eq!(read_snapshot(&mut dup.as_slice(), &base(), NOW, BLOCKS as u64), Err(StreamError::Consensus));
}

#[test]
fn audit_future_blocks_refused_with_real_clock() {
    // Replaying with a clock earlier than the blocks: refused, no state returned.
    let f = fixture();
    assert_eq!(read_snapshot(&mut f.stream.as_slice(), &base(), 100_000, BLOCKS as u64), Err(StreamError::Consensus));
}

#[test]
fn test_vuln_shortened_stream_with_rewritten_footer_restores_old_state_silently() {
    // HIGH: the footer is not anchored to anything outside the file. Keep the
    // first 500 records, write a terminator and the identity of the state at
    // height 593: the stream is accepted as a valid, OLDER chain.
    let f = fixture();
    let mut st = base();
    for b in &f.blocks[..500] { st.apply_block(b, NOW).unwrap(); }
    let mut s = f.stream[..f.offsets[500]].to_vec();
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&identity(&st));
    let old = read_snapshot(&mut s.as_slice(), &base(), NOW, BLOCKS as u64).unwrap();
    assert_eq!(old.height(), 593);
    assert!(old.height() < f.end.height());
}

struct FailAfter { left: usize, buf: Vec<u8> }
impl Write for FailAfter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.left == 0 { return Err(io::Error::new(io::ErrorKind::Other, "disk full")); }
        let n = data.len().min(self.left);
        self.buf.extend_from_slice(&data[..n]);
        self.left -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

#[test]
fn test_vuln_write_failure_leaves_partial_stream_that_must_not_replace_old_copy() {
    // MEDIUM: write_snapshot writes in place. A failure (disk full, crash)
    // leaves a partial stream; the reader refuses it (good), but if it
    // overwrote the only copy the chain is lost. Needs temp file + fsync + rename.
    let f = fixture();
    let mut w = FailAfter { left: f.stream.len() / 2, buf: Vec::new() };
    assert_eq!(write_snapshot(&mut w, &base(), f.blocks.iter(), NOW).err(), Some(StreamError::Io));
    assert!(!w.buf.is_empty());
    assert!(read_snapshot(&mut w.buf.as_slice(), &base(), NOW, BLOCKS as u64).is_err());
}

#[test]
fn audit_writer_refuses_invalid_block_without_state_change() {
    let f = fixture();
    let mut bad = f.blocks[1].clone();
    bad.nonce ^= 1;
    let mut out = Vec::new();
    let r = write_snapshot(&mut out, &base(), [&f.blocks[0], &bad], NOW);
    assert_eq!(r.err(), Some(StreamError::Consensus));
}

// Claude's anchored-read regression reproduced for the new shared parser.
use novbit_core_bridge::chain_stream_candidate::{
    read_snapshot_anchored, publish_snapshot_checked, recover_snapshot_checked, SnapshotLimits,
};
use novbit_core_bridge::chain_block_journal_candidate::Checkpoint;

#[test]
fn fix_anchored_read_refuses_shortened_stream() {
    let f = fixture();
    let mut st = base();
    for b in &f.blocks[..500] { st.apply_block(b, NOW).unwrap(); }
    let mut s = f.stream[..f.offsets[500]].to_vec();
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&identity(&st));
    let (h, tip) = (f.end.height(), f.end.tip());
    assert_eq!(read_snapshot_anchored(&mut s.as_slice(), &base(), NOW, BLOCKS as u64, h, tip),
               Err(StreamError::Identity));
    assert_eq!(read_snapshot_anchored(&mut f.stream.as_slice(), &base(), NOW, BLOCKS as u64, h, tip).unwrap(), f.end);
    assert_eq!(read_snapshot_anchored(&mut f.stream.as_slice(), &base(), NOW, BLOCKS as u64, h, [7; 32]),
               Err(StreamError::Identity));
}

#[test]
fn fix_anchored_read_wrong_base_and_ancestor() {
    let f = small();
    let b = base();
    let mut ancestor = b.clone();
    ancestor.apply_block(&f.blocks[0], NOW).unwrap();
    assert_eq!(read_snapshot_anchored(&mut f.stream.as_slice(), &b, NOW, SMALL as u64,
        ancestor.height(), ancestor.tip()).unwrap(), f.end);
    for (height, tip) in [(b.height()-1, b.tip()), (b.height(), [7; 32])] {
        assert_eq!(read_snapshot_anchored(&mut f.stream.as_slice(), &b, NOW, SMALL as u64, height, tip),
            Err(StreamError::Identity));
    }
}

#[cfg(any(unix, windows))]
mod immutable_snapshot_tests {
    use super::*;
    use std::{fs, path::PathBuf, sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH}};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let id = SERIAL.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("novbit-checked-{}-{time}-{id}",std::process::id()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    fn limits() -> SnapshotLimits { SnapshotLimits { blocks: SMALL as u64, bytes: 16*1024*1024 } }
    fn path(d: &Dir, generation: u64) -> PathBuf { d.0.join(format!("snapshot-{generation:020}.novb")) }
    fn first(d: &Dir) -> (ConsensusState, Vec<u8>) {
        let f = small();
        let base = base();
        let published = publish_snapshot_checked(&d.0, 1, &base, &f.blocks[..2], NOW, limits(),
            Checkpoint::from_state(&base)).unwrap();
        (published.state, fs::read(path(d,1)).unwrap())
    }

    #[test]
    fn fix_atomic_file_write_keeps_previous_generation() {
        // Same safety scenario as Claude's proposed .prev test, using immutable
        // generations rather than replacing .prev or the active filename.
        let d = Dir::new();
        let b = base();
        let f = small();
        let (s1, before) = first(&d);
        let p2 = publish_snapshot_checked(&d.0, 2, &b, &f.blocks, NOW, limits(),
            Checkpoint::from_state(&s1)).unwrap();
        assert_eq!(p2.state, f.end);
        assert_eq!(fs::read(path(&d,1)).unwrap(), before);
        assert_eq!(recover_snapshot_checked(&d.0,2,&b,NOW,limits(),
            Checkpoint::from_state(&f.end)).unwrap(), f.end);
        assert_eq!(recover_snapshot_checked(&d.0,1,&b,NOW,limits(),
            Checkpoint::from_state(&f.end)), Err(StreamError::Identity));
        // Failed validation leaves prior generations intact.
        let mut bad = f.blocks.clone();
        bad[1].nonce ^= 1;
        let old2 = fs::read(path(&d,2)).unwrap();
        assert!(publish_snapshot_checked(&d.0,3,&b,&bad,NOW,limits(),
            Checkpoint::from_state(&s1)).is_err());
        assert!(!path(&d,3).exists());
        assert_eq!(fs::read(path(&d,1)).unwrap(), before);
        assert_eq!(fs::read(path(&d,2)).unwrap(), old2);
    }

    #[test]
    fn fix_duplicate_generation_and_foreign_pending_not_overwritten() {
        let d = Dir::new();
        let b = base();
        let f = small();
        let (_, before) = first(&d);
        let pending = d.0.join("snapshot-foreign.pending");
        fs::write(&pending,b"foreign work").unwrap();
        assert!(publish_snapshot_checked(&d.0,1,&b,&f.blocks,NOW,limits(),
            Checkpoint::from_state(&b)).is_err());
        assert_eq!(fs::read(path(&d,1)).unwrap(), before);
        assert_eq!(fs::read(pending).unwrap(), b"foreign work");
    }

    #[test]
    fn fix_publication_rejects_bad_anchor_and_budget() {
        let d = Dir::new();
        let f = small();
        let b = base();
        let (_, before) = first(&d);
        let bad = Checkpoint { height: f.end.height(), tip: [42; 32] };
        assert_eq!(publish_snapshot_checked(&d.0,2,&b,&f.blocks,NOW,limits(),bad).err(),
            Some(StreamError::Identity));
        assert_eq!(publish_snapshot_checked(&d.0,3,&b,&f.blocks,NOW,
            SnapshotLimits { bytes: 1, ..limits() }, Checkpoint::from_state(&b)).err(),
            Some(StreamError::Limit));
        assert_eq!(publish_snapshot_checked(&d.0,4,&b,&f.blocks,NOW,
            SnapshotLimits { blocks: 1, ..limits() }, Checkpoint::from_state(&b)).err(),
            Some(StreamError::Limit));
        assert!(!path(&d,2).exists() && !path(&d,3).exists() && !path(&d,4).exists());
        assert_eq!(fs::read(path(&d,1)).unwrap(), before);
        assert_eq!(recover_snapshot_checked(&d.0,1,&b,NOW,
            SnapshotLimits { bytes: 1, ..limits() }, Checkpoint::from_state(&b)),Err(StreamError::Limit));
    }
}
