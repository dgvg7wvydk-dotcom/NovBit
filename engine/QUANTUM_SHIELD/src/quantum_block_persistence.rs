use super::{BlockState, QuantumBlock, state_root};

use crate::quantum_replay::Id;

use crate::quantum_ledger::
    quantum_ledger_persistence as storage;

use sha2::{Digest, Sha256};

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8] =
    b"NOVBIT-BLOCK-STATE-SNAPSHOT-V1";

pub const MAX_BYTES: usize =
    17 * 1024 * 1024;

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

fn take<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    count: usize
) -> Result<&'a [u8], &'static str> {

    let end = cursor.checked_add(count)
        .ok_or("offset overflow")?;

    let result = bytes.get(*cursor..end)
        .ok_or("truncated snapshot")?;

    *cursor = end;

    Ok(result)
}

fn number(
    bytes: &[u8],
    cursor: &mut usize
) -> Result<u64, &'static str> {

    Ok(u64::from_le_bytes(
        take(bytes, cursor, 8)?
            .try_into()
            .map_err(|_| "invalid number")?
    ))
}

fn identifier(
    bytes: &[u8],
    cursor: &mut usize
) -> Result<Id, &'static str> {

    take(bytes, cursor, 32)?
        .try_into()
        .map_err(|_| "invalid identifier")
}

pub fn encode(
    state: &BlockState
) -> Result<Vec<u8>, &'static str> {

    if state.chain_id == [0; 32] ||
       state.tip == [0; 32] ||
       state.timestamp == 0 ||
       !state.ledger.invariant() {
        return Err("invalid block state");
    }

    let ledger = storage::encode(&state.ledger)?;

    // Verify that the embedded ledger belongs
    // to the same experimental chain.
    storage::decode(&ledger, &state.chain_id)?;

    let mut bytes = MAGIC.to_vec();

    bytes.extend_from_slice(&state.chain_id);

    bytes.extend_from_slice(
        &state.height.to_le_bytes()
    );

    bytes.extend_from_slice(&state.tip);

    bytes.extend_from_slice(
        &state.timestamp.to_le_bytes()
    );

    bytes.extend_from_slice(
        &state_root(&state.ledger)?
    );

    bytes.extend_from_slice(
        &(ledger.len() as u64).to_le_bytes()
    );

    bytes.extend_from_slice(&ledger);

    let checksum = digest(&bytes);

    bytes.extend_from_slice(&checksum);

    if bytes.len() > MAX_BYTES {
        return Err("snapshot too large");
    }

    Ok(bytes)
}

pub fn decode(
    bytes: &[u8],
    expected_chain: &Id
) -> Result<BlockState, &'static str> {

    if bytes.len() > MAX_BYTES ||
       bytes.len() < MAGIC.len() + 152 {
        return Err("invalid snapshot size");
    }

    let end = bytes.len() - 32;
    let body = &bytes[..end];

    if digest(body).as_slice() != &bytes[end..] {
        return Err("checksum mismatch");
    }

    let mut cursor = 0usize;

    if take(body, &mut cursor, MAGIC.len())?
        != MAGIC {
        return Err("invalid snapshot format");
    }

    let chain_id = identifier(body, &mut cursor)?;

    if chain_id == [0; 32] ||
       &chain_id != expected_chain {
        return Err("wrong chain");
    }

    let height = number(body, &mut cursor)?;
    let tip = identifier(body, &mut cursor)?;
    let timestamp = number(body, &mut cursor)?;
    let root = identifier(body, &mut cursor)?;

    if tip == [0; 32] || timestamp == 0 {
        return Err("invalid header");
    }

    let length = usize::try_from(
        number(body, &mut cursor)?
    ).map_err(|_| "invalid ledger length")?;

    let ledger_bytes = take(
        body, &mut cursor, length
    )?;

    if cursor != body.len() {
        return Err("unexpected trailing data");
    }

    let ledger = storage::decode(
        ledger_bytes, expected_chain
    )?;

    if state_root(&ledger)? != root {
        return Err("state root mismatch");
    }

    if !ledger.invariant() {
        return Err("monetary invariant failure");
    }

    Ok(BlockState {
        chain_id,
        height,
        tip,
        timestamp,
        ledger,
    })
}

// A trusted reference must come from outside
// the snapshot being checked.
pub fn decode_checked(
    bytes: &[u8],
    chain: &Id,
    expected_height: u64,
    expected_tip: &Id,
    expected_timestamp: u64,
    expected_root: &Id
) -> Result<BlockState, &'static str> {

    let state = decode(bytes, chain)?;

    if state.height != expected_height ||
       &state.tip != expected_tip ||
       state.timestamp != expected_timestamp ||
       &state_root(&state.ledger)? != expected_root {
        return Err("trusted checkpoint mismatch");
    }

    Ok(state)
}

fn temporary_path(path: &Path) -> PathBuf {

    let mut name = path.as_os_str().to_os_string();

    name.push(".tmp");

    PathBuf::from(name)
}

pub fn save(
    state: &BlockState,
    path: &Path
) -> Result<(), &'static str> {

    let bytes = encode(state)?;
    let temp = temporary_path(path);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|_| "temporary file unavailable")?;

    let result = file.write_all(&bytes)
        .and_then(|_| file.sync_all());

    drop(file);

    if result.is_err() {
        let _ = fs::remove_file(&temp);
        return Err("snapshot write failed");
    }

    if fs::rename(&temp, path).is_err() {
        let _ = fs::remove_file(&temp);
        return Err("snapshot replacement failed");
    }

    Ok(())
}

fn read_snapshot(
    path: &Path
) -> Result<Vec<u8>, &'static str> {

    let file = File::open(path)
        .map_err(|_| "snapshot unavailable")?;

    let mut bytes = Vec::new();

    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "snapshot read failed")?;

    Ok(bytes)
}

pub fn load(
    path: &Path,
    chain: &Id
) -> Result<BlockState, &'static str> {

    decode(&read_snapshot(path)?, chain)
}

pub fn load_checked(
    path: &Path,
    chain: &Id,
    height: u64,
    tip: &Id,
    timestamp: u64,
    root: &Id
) -> Result<BlockState, &'static str> {

    decode_checked(
        &read_snapshot(path)?,
        chain, height, tip, timestamp, root
    )
}

pub fn apply_and_save(
    state: &mut BlockState,
    block: &QuantumBlock,
    now: u64,
    path: &Path
) -> Result<(), &'static str> {

    let mut candidate = state.clone();

    candidate.apply(block, now)?;

    save(&candidate, path)?;

    *state = candidate;

    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::quantum::{
        generate_keys, key_id,
        HybridPublicKey, HybridSecretKey
    };

    use crate::quantum_block::BlockEntry;

    use crate::quantum_replay::{
        NETWORK, VERSION
    };

    use crate::quantum_transaction::{
        Transaction, sign_transaction
    };

    const CHAIN: Id = [42; 32];
    const CHECKPOINT: Id = [99; 32];
    const NOW: u64 = 100_000;

    struct Fixture {
        state: BlockState,
        public: HybridPublicKey,
        secret: HybridSecretKey,
    }

    fn fixture() -> Fixture {

        let (public, secret) =
            generate_keys().unwrap();

        let state = BlockState::experimental(
            CHAIN,
            CHECKPOINT,
            NOW - 1,
            &[(key_id(&public), 100)]
        ).unwrap();

        Fixture { state, public, secret }
    }

    fn block(
        f: &Fixture,
        nonce: u64,
        timestamp: u64
    ) -> QuantumBlock {

        let tx = sign_transaction(
            Transaction {
                network: NETWORK.to_vec(),
                version: VERSION,
                chain_id: CHAIN,
                sender: key_id(&f.public),
                recipient: [7; 32],
                amount: 25,
                fee: 1,
                nonce,
                valid_from: NOW,
                expires_at: NOW + 600,
            },
            &f.public,
            &f.secret
        ).unwrap();

        f.state.build(
            vec![BlockEntry {
                transaction: tx,
                public: f.public.clone(),
            }],
            timestamp,
            timestamp
        ).unwrap()
    }

    fn populated() -> Fixture {

        let mut f = fixture();

        let b = block(&f, 1, NOW);

        f.state.apply(&b, NOW).unwrap();

        f
    }

    struct TestDir(PathBuf);

    impl TestDir {

        fn new() -> Self {

            let path = std::env::temp_dir().join(
                format!(
                    "novbit-block-state-{}-{}",
                    std::process::id(),
                    rand::random::<u64>()
                )
            );

            fs::create_dir(&path).unwrap();

            Self(path)
        }

        fn file(&self) -> PathBuf {
            self.0.join("state.bin")
        }
    }

    impl Drop for TestDir {

        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn rechecksum(bytes: &mut [u8]) {

        let end = bytes.len() - 32;

        let checksum = digest(&bytes[..end]);

        bytes[end..].copy_from_slice(&checksum);
    }

    #[test]
    fn block_storage_01_initial_roundtrip() {
        let f = fixture();

        assert_eq!(
            decode(&encode(&f.state).unwrap(), &CHAIN)
                .unwrap(),
            f.state
        );
    }

    #[test]
    fn block_storage_02_populated_roundtrip() {
        let f = populated();

        assert_eq!(
            decode(&encode(&f.state).unwrap(), &CHAIN)
                .unwrap(),
            f.state
        );
    }

    #[test]
    fn block_storage_03_deterministic() {
        let f = populated();

        assert_eq!(
            encode(&f.state).unwrap(),
            encode(&f.state.clone()).unwrap()
        );
    }

    #[test]
    fn block_storage_04_wrong_chain() {
        let f = populated();

        assert!(decode(
            &encode(&f.state).unwrap(), &[8; 32]
        ).is_err());
    }

    #[test]
    fn block_storage_05_corruption() {
        let mut bytes =
            encode(&populated().state).unwrap();

        bytes[20] ^= 1;

        assert!(decode(&bytes, &CHAIN).is_err());
    }

    #[test]
    fn block_storage_06_checksum_corruption() {
        let mut bytes =
            encode(&populated().state).unwrap();

        *bytes.last_mut().unwrap() ^= 1;

        assert!(decode(&bytes, &CHAIN).is_err());
    }

    #[test]
    fn block_storage_07_truncation() {
        let bytes =
            encode(&populated().state).unwrap();

        for n in 0..bytes.len() {
            assert!(decode(&bytes[..n], &CHAIN).is_err());
        }
    }

    #[test]
    fn block_storage_08_wrong_magic() {
        let mut bytes =
            encode(&populated().state).unwrap();

        bytes[0] ^= 1;

        rechecksum(&mut bytes);

        assert!(decode(&bytes, &CHAIN).is_err());
    }

    #[test]
    fn block_storage_09_zero_tip() {
        let mut bytes =
            encode(&populated().state).unwrap();

        let offset = MAGIC.len() + 40;

        bytes[offset..offset + 32].fill(0);

        rechecksum(&mut bytes);

        assert!(decode(&bytes, &CHAIN).is_err());
    }

    #[test]
    fn block_storage_10_zero_timestamp() {
        let mut bytes =
            encode(&populated().state).unwrap();

        let offset = MAGIC.len() + 72;

        bytes[offset..offset + 8].fill(0);

        rechecksum(&mut bytes);

        assert!(decode(&bytes, &CHAIN).is_err());
    }

    #[test]
    fn block_storage_11_wrong_root() {
        let mut bytes =
            encode(&populated().state).unwrap();

        bytes[MAGIC.len() + 80] ^= 1;

        rechecksum(&mut bytes);

        assert!(decode(&bytes, &CHAIN).is_err());
    }

    #[test]
    fn block_storage_12_invalid_length() {
        let mut bytes =
            encode(&populated().state).unwrap();

        let offset = MAGIC.len() + 112;

        bytes[offset..offset + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());

        rechecksum(&mut bytes);

        assert!(decode(&bytes, &CHAIN).is_err());
    }

    #[test]
    fn block_storage_13_oversized() {
        let bytes = vec![0; MAX_BYTES + 1];

        assert!(decode(&bytes, &CHAIN).is_err());
    }

    #[test]
    fn block_storage_14_disk_roundtrip() {
        let dir = TestDir::new();
        let f = populated();

        save(&f.state, &dir.file()).unwrap();

        assert_eq!(
            load(&dir.file(), &CHAIN).unwrap(),
            f.state
        );
    }

    #[test]
    fn block_storage_15_missing_file() {
        let dir = TestDir::new();

        assert!(load(&dir.file(), &CHAIN).is_err());
    }

    #[test]
    fn block_storage_16_restore_balances() {
        let f = populated();

        let state = decode(
            &encode(&f.state).unwrap(), &CHAIN
        ).unwrap();

        assert_eq!(
            state.ledger().balance(&key_id(&f.public)),
            74
        );

        assert_eq!(
            state.ledger().balance(&[7; 32]), 25
        );

        assert_eq!(state.ledger().fees(), 1);
    }

    #[test]
    fn block_storage_17_restore_height_tip() {
        let f = populated();

        let state = decode(
            &encode(&f.state).unwrap(), &CHAIN
        ).unwrap();

        assert_eq!(state.height(), 1);
        assert_eq!(state.tip(), f.state.tip());
        assert_eq!(state.timestamp, NOW);
    }

    #[test]
    fn block_storage_18_restore_nonce() {
        let f = populated();

        let state = decode(
            &encode(&f.state).unwrap(), &CHAIN
        ).unwrap();

        assert_eq!(
            state.ledger().last_nonce(&key_id(&f.public)),
            1
        );

        assert_eq!(state.ledger().accepted_count(), 1);
    }

    #[test]
    fn block_storage_19_replay_after_restart() {
        let mut f = fixture();

        let b = block(&f, 1, NOW);

        f.state.apply(&b, NOW).unwrap();

        let mut state = decode(
            &encode(&f.state).unwrap(), &CHAIN
        ).unwrap();

        let before = state.clone();

        assert!(state.apply(&b, NOW).is_err());

        assert_eq!(state, before);
    }

    #[test]
    fn block_storage_20_next_block_after_restart() {
        let mut f = populated();

        f.state = decode(
            &encode(&f.state).unwrap(), &CHAIN
        ).unwrap();

        let next = block(&f, 2, NOW + 1);

        f.state.apply(&next, NOW + 1).unwrap();

        assert_eq!(f.state.height(), 2);

        assert_eq!(
            f.state.ledger().balance(&[7; 32]), 50
        );
    }

    #[test]
    fn block_storage_21_apply_and_save() {
        let dir = TestDir::new();
        let mut f = fixture();

        let b = block(&f, 1, NOW);

        apply_and_save(
            &mut f.state, &b, NOW, &dir.file()
        ).unwrap();

        assert_eq!(
            load(&dir.file(), &CHAIN).unwrap(),
            f.state
        );
    }

    #[test]
    fn block_storage_22_failed_write_atomic() {
        let dir = TestDir::new();
        let mut f = fixture();

        let b = block(&f, 1, NOW);
        let before = f.state.clone();

        let path = dir.0.join("missing").join("state.bin");

        assert!(apply_and_save(
            &mut f.state, &b, NOW, &path
        ).is_err());

        assert_eq!(f.state, before);
    }

    #[test]
    fn block_storage_23_interrupted_write() {
        let dir = TestDir::new();
        let mut f = fixture();

        save(&f.state, &dir.file()).unwrap();

        let before = f.state.clone();

        fs::write(
            temporary_path(&dir.file()),
            b"incomplete snapshot"
        ).unwrap();

        let b = block(&f, 1, NOW);

        assert!(apply_and_save(
            &mut f.state, &b, NOW, &dir.file()
        ).is_err());

        assert_eq!(f.state, before);

        assert_eq!(
            load(&dir.file(), &CHAIN).unwrap(),
            before
        );
    }

    #[test]
    fn block_storage_24_invalid_block_atomic() {
        let dir = TestDir::new();
        let mut f = fixture();

        save(&f.state, &dir.file()).unwrap();

        let before = f.state.clone();

        let mut b = block(&f, 1, NOW);

        b.entries[0].transaction.authorization
            .signature.quantum[0] ^= 1;

        b.seal().unwrap();

        assert!(apply_and_save(
            &mut f.state, &b, NOW, &dir.file()
        ).is_err());

        assert_eq!(f.state, before);

        assert_eq!(
            load(&dir.file(), &CHAIN).unwrap(),
            before
        );
    }

    #[test]
    fn block_storage_25_replace_snapshot() {
        let dir = TestDir::new();
        let mut f = fixture();

        save(&f.state, &dir.file()).unwrap();

        let b = block(&f, 1, NOW);

        apply_and_save(
            &mut f.state, &b, NOW, &dir.file()
        ).unwrap();

        assert_eq!(
            load(&dir.file(), &CHAIN).unwrap(),
            f.state
        );
    }

    #[test]
    fn block_storage_26_trusted_checkpoint() {
        let f = populated();

        let root = state_root(f.state.ledger()).unwrap();

        assert_eq!(
            decode_checked(
                &encode(&f.state).unwrap(),
                &CHAIN,
                f.state.height(),
                &f.state.tip(),
                NOW,
                &root
            ).unwrap(),
            f.state
        );
    }

    #[test]
    fn block_storage_27_rollback_rejected() {
        let mut f = fixture();

        let old = encode(&f.state).unwrap();

        let b = block(&f, 1, NOW);

        f.state.apply(&b, NOW).unwrap();

        assert!(decode_checked(
            &old,
            &CHAIN,
            f.state.height(),
            &f.state.tip(),
            NOW,
            &state_root(f.state.ledger()).unwrap()
        ).is_err());
    }

    #[test]
    fn block_storage_28_forged_height_rejected() {
        let f = populated();

        let mut bytes = encode(&f.state).unwrap();

        let offset = MAGIC.len() + 32;

        bytes[offset..offset + 8]
            .copy_from_slice(&999u64.to_le_bytes());

        rechecksum(&mut bytes);

        assert!(decode_checked(
            &bytes,
            &CHAIN,
            f.state.height(),
            &f.state.tip(),
            NOW,
            &state_root(f.state.ledger()).unwrap()
        ).is_err());
    }

    #[test]
    fn block_storage_29_conservation() {
        let f = populated();

        let state = decode(
            &encode(&f.state).unwrap(), &CHAIN
        ).unwrap();

        assert_eq!(state.ledger().issued(), 100);

        assert!(state.ledger().invariant());
    }

    #[test]
    fn block_storage_30_performance() {
        let dir = TestDir::new();
        let f = populated();

        let start = std::time::Instant::now();

        save(&f.state, &dir.file()).unwrap();

        println!(
            "Quantum block state save: {:?}",
            start.elapsed()
        );

        let start = std::time::Instant::now();

        let restored =
            load(&dir.file(), &CHAIN).unwrap();

        println!(
            "Quantum block state restore: {:?}",
            start.elapsed()
        );

        assert_eq!(restored, f.state);

        println!(
            "Snapshot size: {} bytes",
            encode(&restored).unwrap().len()
        );

        println!("Monetary conservation: OK");
        println!("Historical funds: NOT USED");
    }
}