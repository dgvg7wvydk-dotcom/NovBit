use super::{ReplayRegistry, Id, SignedAuthorization};
use crate::quantum::HybridPublicKey;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

const MAGIC: &[u8] = b"NOVBIT-REPLAY-SNAPSHOT-V1";
const MAX_ENTRIES: usize = 100_000;
const MAX_BYTES: usize = 8 * 1024 * 1024;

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

pub fn encode(
    registry: &ReplayRegistry
) -> Result<Vec<u8>, &'static str> {
    if registry.nonces.len() > MAX_ENTRIES ||
       registry.accepted.len() > MAX_ENTRIES {
        return Err("registry too large");
    }

    let mut owners: Vec<_> =
        registry.nonces.iter().collect();
    owners.sort_by_key(|(owner, _)| **owner);

    let mut accepted: Vec<_> =
        registry.accepted.iter().copied().collect();
    accepted.sort_unstable();

    let mut bytes = MAGIC.to_vec();

    bytes.extend_from_slice(
        &(owners.len() as u64).to_le_bytes()
    );

    let mut total = 0u64;

    for (owner, nonce) in owners {
        if *owner == [0; 32] || *nonce == 0 {
            return Err("invalid owner state");
        }

        total = total.checked_add(*nonce)
            .ok_or("nonce overflow")?;

        bytes.extend_from_slice(owner);
        bytes.extend_from_slice(&nonce.to_le_bytes());
    }

    if total != accepted.len() as u64 {
        return Err("inconsistent registry");
    }

    bytes.extend_from_slice(
        &(accepted.len() as u64).to_le_bytes()
    );

    for id in accepted {
        bytes.extend_from_slice(&id);
    }

    let checksum = digest(&bytes);
    bytes.extend_from_slice(&checksum);

    if bytes.len() > MAX_BYTES {
        return Err("snapshot too large");
    }

    Ok(bytes)
}

pub fn decode(
    bytes: &[u8]
) -> Result<ReplayRegistry, &'static str> {
    if bytes.len() > MAX_BYTES ||
       bytes.len() < MAGIC.len() + 48 {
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

    let owners = number(body, &mut cursor)?;

    if owners > MAX_ENTRIES as u64 {
        return Err("too many owners");
    }

    let mut registry = ReplayRegistry::new();
    let mut previous: Option<Id> = None;
    let mut total = 0u64;

    for _ in 0..owners {
        let owner = identifier(body, &mut cursor)?;
        let nonce = number(body, &mut cursor)?;

        if owner == [0; 32] || nonce == 0 {
            return Err("invalid owner state");
        }

        if previous.is_some_and(|p| p >= owner) {
            return Err("invalid owner order");
        }

        previous = Some(owner);

        total = total.checked_add(nonce)
            .ok_or("nonce overflow")?;

        registry.nonces.insert(owner, nonce);
    }

    let count = number(body, &mut cursor)?;

    if count > MAX_ENTRIES as u64 || count != total {
        return Err("invalid accepted count");
    }

    previous = None;

    for _ in 0..count {
        let id = identifier(body, &mut cursor)?;

        if previous.is_some_and(|p| p >= id) {
            return Err("invalid identifier order");
        }

        previous = Some(id);
        registry.accepted.insert(id);
    }

    if cursor != body.len() {
        return Err("unexpected trailing data");
    }

    Ok(registry)
}

pub fn save(
    registry: &ReplayRegistry,
    path: &Path
) -> Result<(), &'static str> {
    let bytes = encode(registry)?;

    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");

    let temp = std::path::PathBuf::from(name);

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
    path: &Path
) -> Result<ReplayRegistry, &'static str> {
    let file = File::open(path)
        .map_err(|_| "snapshot unavailable")?;

    let mut bytes = Vec::new();

    file.take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "snapshot read failed")?;

    decode(&bytes)
}

pub fn apply_and_save(
    registry: &mut ReplayRegistry,
    signed: &SignedAuthorization,
    public: &HybridPublicKey,
    now: u64,
    path: &Path
) -> Result<Id, &'static str> {
    let mut candidate = registry.clone();

    let id = candidate.apply(signed, public, now)?;

    save(&candidate, path)?;

    *registry = candidate;

    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quantum::{generate_keys, key_id};
    use crate::quantum_replay::{Authorization, authorize};

    const NOW: u64 = 100_000;

    fn fixture() -> (HybridPublicKey, SignedAuthorization) {
        let (public, secret) = generate_keys().unwrap();

        let auth = Authorization::new(
            key_id(&public), [7; 32], 1, NOW, NOW + 600
        );

        let signed =
            authorize(auth, &public, &secret).unwrap();

        (public, signed)
    }

    fn populated() -> ReplayRegistry {
        let (public, signed) = fixture();
        let mut registry = ReplayRegistry::new();
        registry.apply(&signed, &public, NOW).unwrap();
        registry
    }

    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(
                format!(
                    "novbit-persistence-{}-{}",
                    std::process::id(),
                    rand::random::<u64>()
                )
            );
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn file(&self) -> std::path::PathBuf {
            self.0.join("registry.bin")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn persistence_01_empty() {
        let r = ReplayRegistry::new();
        assert_eq!(decode(&encode(&r).unwrap()).unwrap(), r);
    }

    #[test]
    fn persistence_02_populated() {
        let r = populated();
        assert_eq!(decode(&encode(&r).unwrap()).unwrap(), r);
    }

    #[test]
    fn persistence_03_deterministic() {
        let r = populated();
        assert_eq!(
            encode(&r).unwrap(),
            encode(&r.clone()).unwrap()
        );
    }

    #[test]
    fn persistence_04_corruption() {
        let mut b = encode(&populated()).unwrap();
        b[10] ^= 1;
        assert!(decode(&b).is_err());
    }

    #[test]
    fn persistence_05_truncation() {
        let b = encode(&populated()).unwrap();
        for n in 0..b.len() {
            assert!(decode(&b[..n]).is_err());
        }
    }

    #[test]
    fn persistence_06_wrong_format() {
        let mut b = encode(&populated()).unwrap();
        b[0] ^= 1;
        let end = b.len() - 32;
        let checksum = digest(&b[..end]);
        b[end..].copy_from_slice(&checksum);
        assert!(decode(&b).is_err());
    }

    #[test]
    fn persistence_07_disk_roundtrip() {
        let dir = TestDir::new();
        let r = populated();
        save(&r, &dir.file()).unwrap();
        assert_eq!(load(&dir.file()).unwrap(), r);
    }

    #[test]
    fn persistence_08_replay_after_restart() {
        let dir = TestDir::new();
        let (public, signed) = fixture();
        let mut r = ReplayRegistry::new();

        apply_and_save(
            &mut r, &signed, &public, NOW, &dir.file()
        ).unwrap();

        drop(r);

        let mut restored = load(&dir.file()).unwrap();

        assert!(
            restored.apply(&signed, &public, NOW).is_err()
        );

        assert_eq!(
            restored.last_nonce(&key_id(&public)), 1
        );
    }

    #[test]
    fn persistence_09_missing_file() {
        let dir = TestDir::new();
        assert!(load(&dir.file()).is_err());
    }

    #[test]
    fn persistence_10_interrupted_write() {
        let dir = TestDir::new();
        let r = populated();

        save(&r, &dir.file()).unwrap();

        fs::write(
            dir.0.join("registry.bin.tmp"), b"incomplete"
        ).unwrap();

        assert!(
            save(&ReplayRegistry::new(), &dir.file()).is_err()
        );

        assert_eq!(load(&dir.file()).unwrap(), r);
    }

    #[test]
    fn persistence_11_failed_write_atomic() {
        let dir = TestDir::new();
        let (public, signed) = fixture();
        let mut r = ReplayRegistry::new();
        let before = r.clone();
        let path = dir.0.join("missing").join("state.bin");

        assert!(apply_and_save(
            &mut r, &signed, &public, NOW, &path
        ).is_err());

        assert_eq!(r, before);
    }

    #[test]
    fn persistence_12_invalid_signature_atomic() {
        let dir = TestDir::new();
        let (public, mut signed) = fixture();
        signed.signature.quantum[0] ^= 1;

        let mut r = ReplayRegistry::new();

        save(&r, &dir.file()).unwrap();

        let before = fs::read(dir.file()).unwrap();

        assert!(apply_and_save(
            &mut r, &signed, &public, NOW, &dir.file()
        ).is_err());

        assert_eq!(r.accepted_count(), 0);
        assert_eq!(fs::read(dir.file()).unwrap(), before);
    }

    #[test]
    fn persistence_13_replace_snapshot() {
        let dir = TestDir::new();

        save(&ReplayRegistry::new(), &dir.file()).unwrap();

        let r = populated();

        save(&r, &dir.file()).unwrap();

        assert_eq!(load(&dir.file()).unwrap(), r);
    }

    #[test]
    fn persistence_14_inconsistent_counter() {
        let mut r = populated();
        r.accepted.clear();
        assert!(encode(&r).is_err());
    }

    #[test]
    fn persistence_15_oversized_snapshot() {
        assert!(decode(&vec![0; MAX_BYTES + 1]).is_err());
    }

    #[test]
    fn persistence_16_performance() {
        let dir = TestDir::new();
        let r = populated();

        let start = std::time::Instant::now();
        save(&r, &dir.file()).unwrap();

        println!("Snapshot write: {:?}", start.elapsed());

        let start = std::time::Instant::now();
        assert_eq!(load(&dir.file()).unwrap(), r);

        println!("Snapshot restore: {:?}", start.elapsed());
        println!("Replay persistence: OK");
        println!("Historical funds: NOT USED");
    }
}