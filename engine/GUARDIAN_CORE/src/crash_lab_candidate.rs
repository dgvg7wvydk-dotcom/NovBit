//! Test-only abrupt process termination. No network, real funds, or production
//! recovery API. An OS process kill is not a physical power-loss simulation.
use std::{
    cell::RefCell, fs, path::{Path, PathBuf}, process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering}, thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use crate::{
    chain_block_journal_candidate::{BlockJournal, Checkpoint, Limits},
    chain_reorg_journal_candidate::{ActivationAnchor, ForkLimits, PersistentForkChoice},
    chain_stream_candidate::{publish_snapshot_checked, recover_snapshot_checked_expected, SnapshotLimits},
};
use novbit_bulletproofs::{
    block::{Block, Coinbase}, block_codec_r1c11a::{encode_block, decode_block},
    consensus::{ConsensusState, valid_work},
    crypto::{create_output, generate_key, public_key, random_blinding},
    money::reward,
};

const NOW: u64 = 1_000_000;
// 2b, B-05 : porte de 64 a 128 blocs pour contenir une fenetre de maturite et de vraies depenses.
const LIMITS: Limits = Limits { entries: 256, blocks: 128, bytes: 16*1024*1024 };
const SNAP_LIMITS: SnapshotLimits = SnapshotLimits { blocks: 64, bytes: 16*1024*1024 };
const FORK_LIMITS: ForkLimits = ForkLimits { root_entries: 64, generations: 16, branch: LIMITS };
const CHILD_TEST: &str = "crash_lab_candidate::crash_child";
const SENTINEL: &[u8] = b"NOVBIT-CRASH-LAB-ONLY-V1";
static SERIAL: AtomicU64 = AtomicU64::new(0);

struct Armed { stage: String, notification: PathBuf }
thread_local! {
    static ARM: RefCell<Option<Armed>> = RefCell::new(None);
}
pub(crate) fn armed(stage: &str) -> bool {
    ARM.with(|a| a.borrow().as_ref().is_some_and(|x| x.stage == stage))
}
pub(crate) fn hit(stage: &str) {
    // No environmental trigger in regular tests: only the child explicitly arms.
    let marker = ARM.with(|a| a.borrow().as_ref()
        .filter(|x| x.stage == stage).map(|x| x.notification.clone()));
    if let Some(marker) = marker {
        fs::write(marker, stage.as_bytes()).expect("write notification outside journal");
        // Parent kills this process while it is parked here. No destructor or
        // cleanup code is reached. The marker is NOT a durable chain artifact.
        loop { thread::sleep(Duration::from_secs(60)); }
    }
}

struct TempRoot(PathBuf);
impl TempRoot {
    fn new() -> Self {
        let n=SERIAL.fetch_add(1,Ordering::Relaxed);
        let t=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p=std::env::temp_dir().join(format!("novbit-crash-lab-{}-{t}-{n}",std::process::id()));
        fs::create_dir(&p).unwrap();
        fs::create_dir(p.join("data")).unwrap();
        fs::write(p.join("LAB_ONLY"),SENTINEL).unwrap();
        Self(p)
    }
    fn data(&self) -> PathBuf { self.0.join("data") }
}
impl Drop for TempRoot {
    fn drop(&mut self) { let _=fs::remove_dir_all(&self.0); }
}

fn base() -> ConsensusState { ConsensusState::experimental_reference([93;32],100_000).unwrap() }
fn chain(count: usize, step: u64) -> (Vec<Block>, ConsensusState) {
    let mut s=base();
    let mut blocks=Vec::new();
    for _ in 0..count {
        let key=generate_key();
        let blind=random_blinding();
        let mut b=Block::new(s.height()+1,s.tip(),s.timestamp()+step,s.next_bits());
        b.coinbase=Some(Coinbase {
            id:[0;32], output:create_output(public_key(&key),reward(b.height),&blind).unwrap(),
            range_proof: novbit_bulletproofs::crypto::prove_range(&[(reward(b.height), &blind)]).unwrap(),
            blinding:blind.to_bytes(),
        });
        b.seal().unwrap();
        let mut found=false;
        for nonce in 0..1_000_000 {
            b.nonce=nonce;
            b.hash=b.calculate_hash().unwrap();
            if valid_work(&b.hash,b.bits) { found=true; break; }
        }
        assert!(found, "bounded test mining");
        s.apply_block(&b,NOW).unwrap();
        blocks.push(b);
    }
    (blocks,s)
}
fn replay(blocks: &[Block]) -> ConsensusState {
    let mut s=base();
    for b in blocks { s.apply_block(b,NOW).unwrap(); }
    s
}
fn save_blocks(root: &Path, blocks: &[Block]) {
    assert!(blocks.len()>=2);
    for (i,b) in blocks.iter().enumerate() {
        fs::write(root.join(format!("fixture-{i}.bin")),encode_block(b).unwrap()).unwrap();
    }
}
fn load_blocks(root: &Path) -> Vec<Block> {
    let n=(0..).take_while(|i| root.join(format!("fixture-{i}.bin")).is_file()).count();
    assert!(n>=2);
    (0..n).map(|i| decode_block(&fs::read(root.join(format!("fixture-{i}.bin"))).unwrap()).unwrap()).collect()
}
fn save_anchor(root: &Path,a: ActivationAnchor) {
    let mut bytes=a.generation.to_le_bytes().to_vec();
    bytes.extend_from_slice(&a.digest);
    fs::write(root.join("trusted-anchor.bin"),bytes).unwrap();
}
fn load_anchor(root: &Path) -> ActivationAnchor {
    let b=fs::read(root.join("trusted-anchor.bin")).unwrap();
    assert_eq!(b.len(),40);
    ActivationAnchor { generation:u64::from_le_bytes(b[0..8].try_into().unwrap()),
                       digest:b[8..40].try_into().unwrap() }
}

#[test]
fn crash_child() {
    // Ordinary cargo test runs this as a no-op child entry, not a crash trial.
    let Some(raw)=std::env::var_os("NOVBIT_CRASH_LAB_CHILD_ROOT") else { return; };
    let root=PathBuf::from(raw).canonicalize().unwrap();
    let temp=std::env::temp_dir().canonicalize().unwrap();
    assert_eq!(root.parent(),Some(temp.as_path()));
    assert!(root.file_name().unwrap().to_string_lossy().starts_with("novbit-crash-lab-"));
    assert_eq!(fs::read(root.join("LAB_ONLY")).unwrap().as_slice(),SENTINEL);
    let stage=std::env::var("NOVBIT_CRASH_LAB_CHILD_STAGE").unwrap();
    let blocks=load_blocks(&root);
    let data=root.join("data");
    ARM.with(|a| *a.borrow_mut()=Some(Armed { stage:stage.clone(), notification:root.join("hit") }));
    let b=base();
    if stage.starts_with("journal.") {
        let last=blocks.len()-1; // the interrupted block; all previous ones are already durable
        let prior=replay(&blocks[..last]);
        let mut j=BlockJournal::open(&data,&b,Checkpoint::from_state(&prior),NOW,LIMITS).unwrap();
        j.append(&blocks[last],NOW).unwrap();
    } else if stage.starts_with("snapshot.") {
        let prior=replay(&blocks[..1]);
        publish_snapshot_checked(&data,2,&b,&blocks,NOW,SNAP_LIMITS,Checkpoint::from_state(&prior)).unwrap();
    } else if stage.starts_with("fork.") {
        let a=load_anchor(&root);
        let mut f=PersistentForkChoice::open(&data,&b,a,NOW,FORK_LIMITS).unwrap();
        f.consider_branch(&blocks,NOW).unwrap();
    } else { panic!("unknown crash stage"); }
    panic!("expected crash hook not reached: {stage}");
}

fn kill_at(root: &TempRoot, stage: &str) {
    let mut child=Command::new(std::env::current_exe().unwrap())
        .args(["--exact",CHILD_TEST,"--nocapture","--test-threads=1"])
        .env("NOVBIT_CRASH_LAB_CHILD_ROOT",&root.0)
        .env("NOVBIT_CRASH_LAB_CHILD_STAGE",stage)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::inherit())
        .spawn().unwrap();
    let start=Instant::now();
    loop {
        if fs::read(root.0.join("hit")).is_ok_and(|b| b.as_slice()==stage.as_bytes()) {
            // Parent kills child while it is waiting after the requested I/O.
            if let Err(e)=child.kill() {
                let _=child.wait();
                panic!("could not kill {stage}: {e}");
            }
            let status=child.wait().unwrap();
            assert!(!status.success(),"child exited normally: {stage}");
            println!("CRASH_INJECTED {stage}");
            return;
        }
        if let Some(status)=child.try_wait().unwrap() { panic!("child ended before {stage}: {status}"); }
        if start.elapsed()>Duration::from_secs(180) {
            let _=child.kill();
            let _=child.wait();
            panic!("timeout waiting for {stage}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

// Expected visibility while the host OS remains alive after process termination.
// No result here implies the entry would survive a physical power loss.
const JOURNAL: [(&str,bool);8] = [
    ("journal.open",false),("journal.partial",false),("journal.written",false),("journal.file_synced",false),
    ("journal.linked",true),("journal.dir_synced",true),("journal.pending_removed",true),("journal.final_sync",true),
];
const SNAPSHOT: [(&str,bool);9] = [
    ("snapshot.open",false),("snapshot.partial",false),("snapshot.written",false),
    ("snapshot.file_synced",false),("snapshot.verified",false),("snapshot.linked",true),
    ("snapshot.dir_synced",true),("snapshot.pending_removed",true),("snapshot.final_sync",true),
];
const FORK: [(&str,bool);12] = [
    ("fork.branch_created",false),("fork.block_published",false),("fork.branch_verified",false),
    ("fork.branch_root_synced",false),("fork.marker_open",false),("fork.marker_partial",false),
    ("fork.marker_written",false),("fork.marker_synced",false),("fork.marker_linked",true),
    ("fork.marker_dir_synced",true),("fork.marker_removed",true),("fork.final_sync",true),
];

#[cfg(any(unix,windows))]
#[test]
fn journal_crash_matrix() {
    let b=base();
    let (blocks,next)=chain(2,600);
    let old=replay(&blocks[..1]);
    for (stage,published) in JOURNAL {
        let root=TempRoot::new();
        save_blocks(&root.0,&blocks);
        let data=root.data();
        let mut j=BlockJournal::open(&data,&b,Checkpoint::from_state(&b),NOW,LIMITS).unwrap();
        j.append(&blocks[0],NOW).unwrap();
        assert_eq!(j.state(),&old);
        drop(j);
        let old_path=data.join(format!("block-{:020}.nvb",old.height()));
        let new_path=data.join(format!("block-{:020}.nvb",next.height()));
        let preserved=fs::read(&old_path).unwrap();
        kill_at(&root,stage);
        assert_eq!(new_path.is_file(),published,"visibility: {stage}");
        let recovered=BlockJournal::open(&data,&b,Checkpoint::from_state(&old),NOW,LIMITS).unwrap();
        assert_eq!(recovered.state(),if published {&next} else {&old},"state: {stage}");
        drop(recovered);
        let anchored=BlockJournal::open(&data,&b,Checkpoint::from_state(&next),NOW,LIMITS);
        assert_eq!(anchored.is_ok(),published,"new anchor: {stage}");
        if let Ok(j)=anchored { assert_eq!(j.state(),&next); }
        assert_eq!(fs::read(&old_path).unwrap(),preserved,"old record changed: {stage}");
        if published {
            fs::remove_file(new_path).unwrap();
            assert!(BlockJournal::open(&data,&b,Checkpoint::from_state(&next),NOW,LIMITS).is_err());
        }
        println!("CRASH_PASS {stage}");
    }
}

#[cfg(any(unix,windows))]
#[test]
fn snapshot_crash_matrix() {
    let b=base();
    let (blocks,next)=chain(2,600);
    let old=replay(&blocks[..1]);
    for (stage,published) in SNAPSHOT {
        let root=TempRoot::new();
        save_blocks(&root.0,&blocks);
        let data=root.data();
        publish_snapshot_checked(&data,1,&b,&blocks[..1],NOW,SNAP_LIMITS,Checkpoint::from_state(&b)).unwrap();
        let old_path=data.join(format!("snapshot-{:020}.novb",1));
        let new_path=data.join(format!("snapshot-{:020}.novb",2));
        let preserved=fs::read(&old_path).unwrap();
        kill_at(&root,stage);
        assert_eq!(new_path.is_file(),published,"visibility: {stage}");
        let restore=recover_snapshot_checked_expected(&data,2,&b,NOW,SNAP_LIMITS,
            Checkpoint::from_state(&old),&next);
        assert_eq!(restore.is_ok(),published,"anchored recovery: {stage}");
        if let Ok(state)=restore { assert_eq!(state,next); }
        assert_eq!(recover_snapshot_checked_expected(&data,1,&b,NOW,SNAP_LIMITS,
            Checkpoint::from_state(&old),&old).unwrap(),old);
        assert_eq!(fs::read(&old_path).unwrap(),preserved,"old snapshot changed: {stage}");
        // Never allow an older generation to satisfy an expected newer state.
        assert!(recover_snapshot_checked_expected(&data,1,&b,NOW,SNAP_LIMITS,
            Checkpoint::from_state(&old),&next).is_err());
        if published {
            fs::remove_file(new_path).unwrap();
            assert!(recover_snapshot_checked_expected(&data,2,&b,NOW,SNAP_LIMITS,
                Checkpoint::from_state(&old),&next).is_err());
        }
        println!("CRASH_PASS {stage}");
    }
}

#[cfg(any(unix,windows))]
#[test]
fn fork_crash_matrix() {
    let b=base();
    let (first,old)=chain(1,600);
    let (other,next)=chain(2,610);
    assert_ne!(first[0].hash,other[0].hash);
    assert!(next.work()>old.work());
    for (stage,published) in FORK {
        let root=TempRoot::new();
        save_blocks(&root.0,&other);
        let data=root.data();
        let mut f=PersistentForkChoice::open(&data,&b,ActivationAnchor::from_trusted_base(&b),NOW,FORK_LIMITS).unwrap();
        let a=f.consider_branch(&first,NOW).unwrap().anchor;
        save_anchor(&root.0,a);
        assert_eq!(f.state().unwrap(),&old);
        drop(f);
        let old_path=data.join(format!("active-{:020}.nvb",1));
        let new_path=data.join(format!("active-{:020}.nvb",2));
        let preserved=fs::read(&old_path).unwrap();
        kill_at(&root,stage);
        assert_eq!(new_path.is_file(),published,"visibility: {stage}");
        let r=PersistentForkChoice::open(&data,&b,a,NOW,FORK_LIMITS).unwrap();
        let expected=if published {&next} else {&old};
        assert_eq!(r.state().unwrap(),expected,"state: {stage}");
        let observed=r.anchor().unwrap();
        assert_eq!(observed.generation,if published {2} else {1});
        assert_eq!(fs::read(&old_path).unwrap(),preserved,"old activation changed: {stage}");
        drop(r);
        if published {
            // Model a separately retained anchor after observing the new state.
            // This does not claim that the killed writer acknowledged a commit.
            fs::remove_file(new_path).unwrap();
            assert!(PersistentForkChoice::open(&data,&b,observed,NOW,FORK_LIMITS).is_err());
        }
        println!("CRASH_PASS {stage}");
    }
}

// ---- 2b, B-05: the same interruptions while persisting blocks that contain REAL ordinary transactions ----
use novbit_bulletproofs::{
    crypto::{prove_range, Scalar}, money::UNIT, transaction::SignedTransaction,
    transaction_intent::{Id, TransactionIntent, NETWORK, VERSION},
};
use ed25519_dalek::SigningKey;

fn spend_block(s: &mut ConsensusState, v: &mut Vec<Block>, owner: Id, blind: &Scalar, txs: Vec<SignedTransaction>) -> Id {
    let mut b=Block::new(s.height()+1,s.tip(),s.timestamp()+600,s.next_bits());
    let amount=reward(b.height)+txs.iter().map(|t| t.intent.fee).sum::<u64>();
    b.transactions=txs;
    b.coinbase=Some(Coinbase { id:[0;32], output:create_output(owner,amount,blind).unwrap(),
        range_proof:prove_range(&[(amount,blind)]).unwrap(), blinding:blind.to_bytes() });
    b.seal().unwrap();
    for nonce in 0..1_000_000u64 {
        b.nonce=nonce; b.hash=b.calculate_hash().unwrap();
        if valid_work(&b.hash,b.bits) { break; }
    }
    s.apply_block(&b,NOW).unwrap();
    let id=b.coinbase.as_ref().unwrap().id; v.push(b); id
}
fn payment(key: &SigningKey, input: Id, outs: &[(Id,u64,Scalar)], fee: u64) -> SignedTransaction {
    let open: Vec<_>=outs.iter().map(|(_,a,b)| (*a,b)).collect();
    let mut tx=SignedTransaction::new(TransactionIntent { network:NETWORK.to_vec(), version:VERSION, inputs:vec![input],
        outputs:outs.iter().map(|(o,a,b)| create_output(*o,*a,b).unwrap()).collect(),
        range_proof:prove_range(&open).unwrap(), fee }).unwrap();
    tx.sign(&[key]).unwrap(); tx
}
/// (common maturity window + block spending one way), (same window + two blocks spending the SAME input differently).
fn spending_branches() -> (Vec<Block>,Vec<Block>) {
    let (alice,bob,carol)=(generate_key(),generate_key(),generate_key());
    let (a,b)=(random_blinding(),random_blinding());
    let mut s=base(); let mut common=Vec::new();
    let first=spend_block(&mut s,&mut common,public_key(&alice),&a,vec![]);
    for _ in 0..99 { spend_block(&mut s,&mut common,public_key(&generate_key()),&random_blinding(),vec![]); }
    let miner=public_key(&generate_key());
    let (mut s1,mut old)=(s.clone(),common.clone());
    spend_block(&mut s1,&mut old,miner,&random_blinding(),vec![payment(&alice,first,&[(public_key(&carol),50*UNIT,a)],0)]);
    let (mut s2,mut new)=(s,common);
    let t=payment(&alice,first,&[(public_key(&bob),30*UNIT,b),(public_key(&alice),20*UNIT-7,a-b)],7);
    let bob_out=t.output_ids[0];
    spend_block(&mut s2,&mut new,miner,&random_blinding(),vec![t]);
    spend_block(&mut s2,&mut new,miner,&random_blinding(),vec![payment(&bob,bob_out,&[(public_key(&carol),30*UNIT,b)],0)]);
    (old,new)
}

#[cfg(any(unix,windows))]
#[test]
fn journal_crash_matrix_with_transactions() {
    let b=base();
    let (_,blocks)=spending_branches(); let last=blocks.len()-1;
    assert_eq!(blocks[last].transactions.len(),1);
    let (old,next)=(replay(&blocks[..last]),replay(&blocks));
    for (stage,published) in JOURNAL {
        let root=TempRoot::new(); save_blocks(&root.0,&blocks); let data=root.data();
        let mut j=BlockJournal::open(&data,&b,Checkpoint::from_state(&b),NOW,LIMITS).unwrap();
        for x in &blocks[..last] { j.append(x,NOW).unwrap(); }
        drop(j);
        kill_at(&root,stage);
        let mut r=BlockJournal::open(&data,&b,Checkpoint::from_state(&old),NOW,LIMITS).unwrap();
        // ConsensusState equality covers every UTXO, every known identifier, maturity, supply, work and tip.
        assert_eq!(r.state(),if published {&next} else {&old},"state: {stage}");
        // The interrupted writer can resume: the block is appended once, never twice.
        if published { assert!(r.append(&blocks[last],NOW).is_err()); } else { r.append(&blocks[last],NOW).unwrap(); }
        drop(r);
        assert_eq!(BlockJournal::open(&data,&b,Checkpoint::from_state(&next),NOW,LIMITS).unwrap().state(),&next,"resumed: {stage}");
        println!("CRASH_PASS_TX {stage}");
    }
}

#[cfg(any(unix,windows))]
#[test]
fn fork_crash_matrix_with_transactions() {
    let b=base();
    let (first,other)=spending_branches();
    let (old,next)=(replay(&first),replay(&other));
    assert!(next.work()>old.work());
    for (stage,published) in FORK {
        let root=TempRoot::new(); save_blocks(&root.0,&other); let data=root.data();
        let mut f=PersistentForkChoice::open(&data,&b,ActivationAnchor::from_trusted_base(&b),NOW,FORK_LIMITS).unwrap();
        let a=f.consider_branch(&first,NOW).unwrap().anchor;
        save_anchor(&root.0,a); drop(f);
        kill_at(&root,stage);
        let mut r=PersistentForkChoice::open(&data,&b,a,NOW,FORK_LIMITS).unwrap();
        assert_eq!(r.state().unwrap(),if published {&next} else {&old},"state: {stage}");
        if !published { r.consider_branch(&other,NOW).unwrap(); }
        let done=r.anchor().unwrap(); drop(r);
        assert_eq!(PersistentForkChoice::open(&data,&b,done,NOW,FORK_LIMITS).unwrap().state().unwrap(),&next,"resumed: {stage}");
        println!("CRASH_PASS_TX {stage}");
    }
}
