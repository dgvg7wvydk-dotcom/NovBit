use super::QuantumLedger;

use crate::quantum::HybridPublicKey;

use crate::quantum_replay::{
    Id,
    quantum_persistence as replay_storage,
};

use crate::quantum_transaction::{
    SignedTransaction,
    MAX_SUPPLY,
};

use sha2::{Digest, Sha256};

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"NOVBIT-LEDGER-SNAPSHOT-V1";

const MAX_ACCOUNTS: usize = 100_000;

const MAX_BYTES: usize = 16 * 1024 * 1024;

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

fn take<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    size: usize
) -> Result<&'a [u8], &'static str> {

    let end = cursor.checked_add(size)
        .ok_or("offset overflow")?;

    let value = bytes.get(*cursor..end)
        .ok_or("truncated snapshot")?;

    *cursor = end;

    Ok(value)
}

fn number(
    bytes: &[u8],
    cursor: &mut usize
) -> Result<u64, &'static str> {

    Ok(u64::from_le_bytes(
        take(bytes, cursor, 8)?
            .try_into()
            .map_err(|_| "invalid integer")?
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

fn validate(
    ledger: &QuantumLedger
) -> Result<(), &'static str> {

    if ledger.chain_id == [0; 32] {
        return Err("invalid chain");
    }

    if ledger.issued > MAX_SUPPLY {
        return Err("invalid supply");
    }

    if ledger.balances.len() > MAX_ACCOUNTS {
        return Err("too many accounts");
    }

    if ledger.balances.iter().any(
        |(owner, amount)| *owner == [0; 32] || *amount == 0
    ) {
        return Err("invalid account");
    }

    if !ledger.invariant() {
        return Err("monetary conservation failed");
    }

    Ok(())
}

pub fn encode(
    ledger: &QuantumLedger
) -> Result<Vec<u8>, &'static str> {

    validate(ledger)?;

    let replay = replay_storage::encode(&ledger.replay)?;

    let mut bytes = MAGIC.to_vec();

    bytes.extend_from_slice(&ledger.chain_id);

    bytes.extend_from_slice(&ledger.issued.to_le_bytes());

    bytes.extend_from_slice(&ledger.fees.to_le_bytes());

    bytes.extend_from_slice(
        &(ledger.balances.len() as u64).to_le_bytes()
    );

    for (owner, amount) in &ledger.balances {
        bytes.extend_from_slice(owner);
        bytes.extend_from_slice(&amount.to_le_bytes());
    }

    bytes.extend_from_slice(
        &(replay.len() as u64).to_le_bytes()
    );

    bytes.extend_from_slice(&replay);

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
) -> Result<QuantumLedger, &'static str> {

    if bytes.len() > MAX_BYTES ||
       bytes.len() < MAGIC.len() + 96 {
        return Err("invalid snapshot size");
    }

    let end = bytes.len() - 32;

    let body = &bytes[..end];

    if digest(body).as_slice() != &bytes[end..] {
        return Err("checksum mismatch");
    }

    let mut cursor = 0usize;

    if take(body, &mut cursor, MAGIC.len())? != MAGIC {
        return Err("invalid format");
    }

    let chain_id = identifier(body, &mut cursor)?;

    if chain_id != *expected_chain || chain_id == [0; 32] {
        return Err("wrong chain");
    }

    let issued = number(body, &mut cursor)?;

    let fees = number(body, &mut cursor)?;

    let count = number(body, &mut cursor)?;

    if count > MAX_ACCOUNTS as u64 {
        return Err("too many accounts");
    }

    let mut balances = BTreeMap::new();

    let mut previous: Option<Id> = None;

    for _ in 0..count {

        let owner = identifier(body, &mut cursor)?;

        let amount = number(body, &mut cursor)?;

        if owner == [0; 32] || amount == 0 {
            return Err("invalid account");
        }

        if previous.is_some_and(|p| p >= owner) {
            return Err("invalid account order");
        }

        previous = Some(owner);

        balances.insert(owner, amount);
    }

    let replay_size = usize::try_from(
        number(body, &mut cursor)?
    ).map_err(|_| "invalid replay size")?;

    let replay_bytes = take(
        body, &mut cursor, replay_size
    )?;

    let replay = replay_storage::decode(replay_bytes)?;

    if cursor != body.len() {
        return Err("unexpected trailing data");
    }

    let ledger = QuantumLedger {
        chain_id,
        balances,
        replay,
        issued,
        fees,
    };

    validate(&ledger)?;

    Ok(ledger)
}

fn temporary_path(path: &Path) -> PathBuf {

    let mut name = path.as_os_str().to_os_string();

    name.push(".tmp");

    PathBuf::from(name)
}

pub fn save(
    ledger: &QuantumLedger,
    path: &Path
) -> Result<(), &'static str> {

    let bytes = encode(ledger)?;

    let temp = temporary_path(path);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(|_| "temporary file unavailable")?;

    let written = file.write_all(&bytes)
        .and_then(|_| file.sync_all());

    drop(file);

    if written.is_err() {

        let _ = fs::remove_file(&temp);

        return Err("snapshot write failed");
    }

    if fs::rename(&temp, path).is_err() {

        let _ = fs::remove_file(&temp);

        return Err("snapshot replacement failed");
    }

    Ok(())
}

pub fn load(
    path: &Path,
    expected_chain: &Id
) -> Result<QuantumLedger, &'static str> {

    let file = File::open(path)
        .map_err(|_| "snapshot unavailable")?;

    let mut bytes = Vec::new();

    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "snapshot read failed")?;

    decode(&bytes, expected_chain)
}

pub fn apply_and_save(
    ledger: &mut QuantumLedger,
    signed: &SignedTransaction,
    public: &HybridPublicKey,
    now: u64,
    path: &Path
) -> Result<Id, &'static str> {

    let mut candidate = ledger.clone();

    let id = candidate.apply(signed, public, now)?;

    save(&candidate, path)?;

    *ledger = candidate;

    Ok(id)
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::quantum::{
        generate_keys,
        key_id,
        HybridSecretKey,
    };

    use crate::quantum_replay::{NETWORK, VERSION};

    use crate::quantum_transaction::{
        Transaction,
        sign_transaction,
        UNIT,
    };

    const CHAIN: Id = [42; 32];
    const NOW: u64 = 100_000;

    struct Fixture {
        ledger: QuantumLedger,
        public: HybridPublicKey,
        secret: HybridSecretKey,
    }

    fn fixture() -> Fixture {

        let (public, secret) = generate_keys().unwrap();

        let ledger = QuantumLedger::experimental(
            CHAIN,
            &[(key_id(&public), 100 * UNIT)]
        ).unwrap();

        Fixture { ledger, public, secret }
    }

    fn transaction(
        f: &Fixture,
        nonce: u64
    ) -> SignedTransaction {

        sign_transaction(
            Transaction {
                network: NETWORK.to_vec(),
                version: VERSION,
                chain_id: CHAIN,
                sender: key_id(&f.public),
                recipient: [7; 32],
                amount: 25 * UNIT,
                fee: UNIT,
                nonce,
                valid_from: NOW,
                expires_at: NOW + 600,
            },
            &f.public,
            &f.secret
        ).unwrap()
    }

    fn populated() -> QuantumLedger {

        let mut f = fixture();

        let tx = transaction(&f, 1);

        f.ledger.apply(&tx, &f.public, NOW).unwrap();

        f.ledger
    }

    struct TestDir(PathBuf);

    impl TestDir {

        fn new() -> Self {

            let path = std::env::temp_dir().join(
                format!(
                    "novbit-ledger-{}-{}",
                    std::process::id(),
                    rand::random::<u64>()
                )
            );

            fs::create_dir(&path).unwrap();

            Self(path)
        }

        fn file(&self) -> PathBuf {
            self.0.join("ledger.bin")
        }
    }

    impl Drop for TestDir {

        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn rehash(bytes: &mut [u8]) {

        let end = bytes.len() - 32;

        let checksum = digest(&bytes[..end]);

        bytes[end..].copy_from_slice(&checksum);
    }

    #[test]
    fn ledger_storage_01_empty() {

        let l = QuantumLedger::experimental(
            CHAIN, &[]
        ).unwrap();

        assert_eq!(
            decode(&encode(&l).unwrap(), &CHAIN).unwrap(),
            l
        );
    }

    #[test]
    fn ledger_storage_02_populated() {

        let l = populated();

        assert_eq!(
            decode(&encode(&l).unwrap(), &CHAIN).unwrap(),
            l
        );
    }

    #[test]
    fn ledger_storage_03_deterministic() {

        let l = populated();

        assert_eq!(
            encode(&l).unwrap(),
            encode(&l.clone()).unwrap()
        );
    }

    #[test]
    fn ledger_storage_04_account_order() {

        let a = QuantumLedger::experimental(
            CHAIN, &[([1; 32], 10), ([2; 32], 20)]
        ).unwrap();

        let b = QuantumLedger::experimental(
            CHAIN, &[([2; 32], 20), ([1; 32], 10)]
        ).unwrap();

        assert_eq!(encode(&a).unwrap(), encode(&b).unwrap());
    }

    #[test]
    fn ledger_storage_05_wrong_chain() {

        let b = encode(&populated()).unwrap();

        assert!(decode(&b, &[99; 32]).is_err());
    }

    #[test]
    fn ledger_storage_06_corruption() {

        let mut b = encode(&populated()).unwrap();

        b[10] ^= 1;

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_07_checksum_corruption() {

        let mut b = encode(&populated()).unwrap();

        let end = b.len() - 1;

        b[end] ^= 1;

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_08_truncation() {

        let b = encode(&populated()).unwrap();

        for n in 0..b.len() {
            assert!(decode(&b[..n], &CHAIN).is_err());
        }
    }

    #[test]
    fn ledger_storage_09_wrong_magic() {

        let mut b = encode(&populated()).unwrap();

        b[0] ^= 1;

        rehash(&mut b);

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_10_supply_modified() {

        let mut b = encode(&populated()).unwrap();

        b[MAGIC.len() + 32] ^= 1;

        rehash(&mut b);

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_11_fee_modified() {

        let mut b = encode(&populated()).unwrap();

        b[MAGIC.len() + 40] ^= 1;

        rehash(&mut b);

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_12_account_limit() {

        let mut b = encode(&populated()).unwrap();

        let offset = MAGIC.len() + 48;

        b[offset..offset + 8].copy_from_slice(
            &((MAX_ACCOUNTS + 1) as u64).to_le_bytes()
        );

        rehash(&mut b);

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_13_zero_owner() {

        let mut b = encode(&populated()).unwrap();

        let offset = MAGIC.len() + 56;

        b[offset..offset + 32].fill(0);

        rehash(&mut b);

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_14_zero_balance() {

        let mut b = encode(&populated()).unwrap();

        let offset = MAGIC.len() + 88;

        b[offset..offset + 8].fill(0);

        rehash(&mut b);

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_15_duplicate_owner() {

        let l = QuantumLedger::experimental(
            CHAIN, &[([1; 32], 10), ([2; 32], 20)]
        ).unwrap();

        let mut b = encode(&l).unwrap();

        let offset = MAGIC.len() + 96;

        b[offset..offset + 32].fill(1);

        rehash(&mut b);

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_16_oversized() {

        let b = vec![0; MAX_BYTES + 1];

        assert!(decode(&b, &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_17_invalid_state() {

        let mut l = populated();

        l.issued += 1;

        assert!(encode(&l).is_err());
    }

    #[test]
    fn ledger_storage_18_disk_roundtrip() {

        let dir = TestDir::new();

        let l = populated();

        save(&l, &dir.file()).unwrap();

        assert_eq!(load(&dir.file(), &CHAIN).unwrap(), l);
    }

    #[test]
    fn ledger_storage_19_missing_file() {

        let dir = TestDir::new();

        assert!(load(&dir.file(), &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_20_replace_snapshot() {

        let dir = TestDir::new();

        let mut f = fixture();

        save(&f.ledger, &dir.file()).unwrap();

        let tx = transaction(&f, 1);

        apply_and_save(
            &mut f.ledger, &tx, &f.public,
            NOW, &dir.file()
        ).unwrap();

        assert_eq!(
            load(&dir.file(), &CHAIN).unwrap(),
            f.ledger
        );
    }

    #[test]
    fn ledger_storage_21_replay_after_restart() {

        let dir = TestDir::new();

        let mut f = fixture();

        let tx = transaction(&f, 1);

        apply_and_save(
            &mut f.ledger, &tx, &f.public,
            NOW, &dir.file()
        ).unwrap();

        let mut restored = load(
            &dir.file(), &CHAIN
        ).unwrap();

        let before = restored.clone();

        assert!(
            restored.apply(&tx, &f.public, NOW).is_err()
        );

        assert_eq!(restored, before);
    }

    #[test]
    fn ledger_storage_22_next_nonce_after_restart() {

        let dir = TestDir::new();

        let mut f = fixture();

        let tx = transaction(&f, 1);

        apply_and_save(
            &mut f.ledger, &tx, &f.public,
            NOW, &dir.file()
        ).unwrap();

        f.ledger = load(&dir.file(), &CHAIN).unwrap();

        let tx2 = transaction(&f, 2);

        apply_and_save(
            &mut f.ledger, &tx2, &f.public,
            NOW, &dir.file()
        ).unwrap();

        assert_eq!(
            f.ledger.last_nonce(&key_id(&f.public)), 2
        );

        assert_eq!(f.ledger.accepted_count(), 2);

        assert_eq!(f.ledger.fees(), 2 * UNIT);
    }

    #[test]
    fn ledger_storage_23_failed_write_atomic() {

        let dir = TestDir::new();

        let mut f = fixture();

        let tx = transaction(&f, 1);

        let before = f.ledger.clone();

        let path = dir.0.join("missing").join("ledger.bin");

        assert!(apply_and_save(
            &mut f.ledger, &tx, &f.public,
            NOW, &path
        ).is_err());

        assert_eq!(f.ledger, before);
    }

    #[test]
    fn ledger_storage_24_interrupted_write() {

        let dir = TestDir::new();

        let mut f = fixture();

        save(&f.ledger, &dir.file()).unwrap();

        let before = f.ledger.clone();

        fs::write(
            temporary_path(&dir.file()),
            b"incomplete snapshot"
        ).unwrap();

        let tx = transaction(&f, 1);

        assert!(apply_and_save(
            &mut f.ledger, &tx, &f.public,
            NOW, &dir.file()
        ).is_err());

        assert_eq!(f.ledger, before);

        assert_eq!(
            load(&dir.file(), &CHAIN).unwrap(),
            before
        );
    }

    #[test]
    fn ledger_storage_25_forgery_atomic() {

        let dir = TestDir::new();

        let mut f = fixture();

        save(&f.ledger, &dir.file()).unwrap();

        let before = fs::read(dir.file()).unwrap();

        let state = f.ledger.clone();

        let mut tx = transaction(&f, 1);

        tx.authorization.signature.quantum[0] ^= 1;

        assert!(apply_and_save(
            &mut f.ledger, &tx, &f.public,
            NOW, &dir.file()
        ).is_err());

        assert_eq!(f.ledger, state);

        assert_eq!(fs::read(dir.file()).unwrap(), before);
    }

    #[test]
    fn ledger_storage_26_conservation_after_restart() {

        let dir = TestDir::new();

        let l = populated();

        save(&l, &dir.file()).unwrap();

        let restored = load(
            &dir.file(), &CHAIN
        ).unwrap();

        assert_eq!(restored.total(), Ok(100 * UNIT));

        assert_eq!(restored.fees(), UNIT);

        assert!(restored.invariant());
    }

    #[test]
    fn ledger_storage_27_maximum_supply() {

        let l = QuantumLedger::experimental(
            CHAIN, &[([1; 32], MAX_SUPPLY)]
        ).unwrap();

        let restored = decode(
            &encode(&l).unwrap(), &CHAIN
        ).unwrap();

        assert_eq!(restored.issued(), MAX_SUPPLY);

        assert!(restored.invariant());
    }

    #[test]
    fn ledger_storage_28_disk_corruption() {

        let dir = TestDir::new();

        let l = populated();

        save(&l, &dir.file()).unwrap();

        let mut b = fs::read(dir.file()).unwrap();

        b[10] ^= 1;

        fs::write(dir.file(), b).unwrap();

        assert!(load(&dir.file(), &CHAIN).is_err());
    }

    #[test]
    fn ledger_storage_29_failed_replacement() {

        let dir = TestDir::new();

        let mut f = fixture();

        let tx = transaction(&f, 1);

        let before = f.ledger.clone();

        fs::create_dir(dir.file()).unwrap();

        assert!(apply_and_save(
            &mut f.ledger, &tx, &f.public,
            NOW, &dir.file()
        ).is_err());

        assert_eq!(f.ledger, before);

        assert!(!temporary_path(&dir.file()).exists());
    }

    #[test]
    fn ledger_storage_30_performance() {

        let dir = TestDir::new();

        let mut f = fixture();

        let tx = transaction(&f, 1);

        let start = std::time::Instant::now();

        apply_and_save(
            &mut f.ledger, &tx, &f.public,
            NOW, &dir.file()
        ).unwrap();

        println!(
            "Quantum ledger durable write: {:?}",
            start.elapsed()
        );

        let start = std::time::Instant::now();

        let restored = load(
            &dir.file(), &CHAIN
        ).unwrap();

        println!(
            "Quantum ledger restoration: {:?}",
            start.elapsed()
        );

        println!(
            "Snapshot size: {} bytes",
            fs::metadata(dir.file()).unwrap().len()
        );

        assert_eq!(restored, f.ledger);

        println!("Balances: OK");
        println!("Replay counters: OK");
        println!("Monetary conservation: OK");
        println!("Historical funds: NOT USED");
    }
}