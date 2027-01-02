#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write, Seek, SeekFrom};
use std::path::Path;

use crate::payment_proof_pp1::VerifiedPayment;

pub type Id = [u8; 32];

const MAGIC: &[u8; 8] = b"NOVBPR02";
const RECORD_SIZE: usize = 64;

pub const MAX_RECORDS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    Io,
    Busy,
    Format,
    Duplicate,
    Capacity,
    InvalidIdentity,
    Poisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PaymentKey {
    network: Id,
    output: Id,
}

pub struct PaymentRegistry {
    file: File,
    entries: BTreeSet<PaymentKey>,
    poisoned: bool,
}

impl PaymentRegistry {

    pub fn create(path: &Path) -> Result<Self, RegistryError> {

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|_| RegistryError::Io)?;

        file.try_lock()
            .map_err(|_| RegistryError::Busy)?;

        file.write_all(MAGIC)
            .map_err(|_| RegistryError::Io)?;

        file.sync_all()
            .map_err(|_| RegistryError::Io)?;

        Ok(Self {
            file,
            entries: BTreeSet::new(),
            poisoned: false,
        })
    }

    pub fn open(path: &Path) -> Result<Self, RegistryError> {

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| RegistryError::Io)?;

        file.try_lock()
            .map_err(|_| RegistryError::Busy)?;

        let size = file.metadata()
            .map_err(|_| RegistryError::Io)?
            .len();

        let max_size =
            (MAGIC.len() + MAX_RECORDS * RECORD_SIZE) as u64;

        if size < MAGIC.len() as u64 || size > max_size {
            return Err(RegistryError::Format);
        }

        if (size - MAGIC.len() as u64)
            % RECORD_SIZE as u64 != 0
        {
            return Err(RegistryError::Format);
        }

        let mut header = [0u8; 8];

        file.read_exact(&mut header)
            .map_err(|_| RegistryError::Io)?;

        if &header != MAGIC {
            return Err(RegistryError::Format);
        }

        let count =
            (size as usize - MAGIC.len()) / RECORD_SIZE;

        let mut entries = BTreeSet::new();

        for _ in 0..count {

            let mut network = [0u8; 32];
            let mut output = [0u8; 32];

            file.read_exact(&mut network)
                .map_err(|_| RegistryError::Io)?;

            file.read_exact(&mut output)
                .map_err(|_| RegistryError::Io)?;

            let key = Self::key(network, output)?;

            if !entries.insert(key) {
                return Err(RegistryError::Format);
            }
        }

        let mut extra = [0u8; 1];

        if file.read(&mut extra)
            .map_err(|_| RegistryError::Io)? != 0
        {
            return Err(RegistryError::Format);
        }

        Ok(Self {
            file,
            entries,
            poisoned: false,
        })
    }

    fn key(
        network: Id,
        output: Id,
    ) -> Result<PaymentKey, RegistryError> {

        if network == [0u8; 32] ||
            output == [0u8; 32]
        {
            return Err(RegistryError::InvalidIdentity);
        }

        Ok(PaymentKey { network, output })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(
        &self,
        network: Id,
        output: Id,
    ) -> Result<bool, RegistryError> {

        if self.poisoned {
            return Err(RegistryError::Poisoned);
        }

        Ok(self.entries.contains(
            &Self::key(network, output)?
        ))
    }

    // Caller must supply the result of successful PP2
    // verification, not a deserialized or fabricated value.
    pub fn record_verified(
        &mut self,
        payment: &VerifiedPayment,
    ) -> Result<(), RegistryError> {

        self.record_key(Self::key(
            payment.receipt.chain_id,
            payment.receipt.output_id,
        )?)
    }

    fn record_key(
        &mut self,
        key: PaymentKey,
    ) -> Result<(), RegistryError> {

        if self.poisoned {
            return Err(RegistryError::Poisoned);
        }

        if self.entries.contains(&key) {
            return Err(RegistryError::Duplicate);
        }

        if self.entries.len() >= MAX_RECORDS {
            return Err(RegistryError::Capacity);
        }

        let mut record = [0u8; RECORD_SIZE];

        record[..32].copy_from_slice(&key.network);
        record[32..].copy_from_slice(&key.output);

        // A failed write or sync makes this instance unusable.
        self.poisoned = true;

        self.file.seek(SeekFrom::End(0))
            .map_err(|_| RegistryError::Io)?;

        self.file.write_all(&record)
            .map_err(|_| RegistryError::Io)?;

        self.file.sync_all()
            .map_err(|_| RegistryError::Io)?;

        self.entries.insert(key);
        self.poisoned = false;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestFile(PathBuf);

    impl TestFile {
        fn new() -> Self {
            let id = COUNTER.fetch_add(
                1, Ordering::Relaxed
            );

            Self(std::env::temp_dir().join(format!(
                "novbit-pp2-r2-{}-{}-{}.bin",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(
                        std::time::UNIX_EPOCH
                    ).unwrap().as_nanos(),
                id,
            )))
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn key(n: u8, o: u8) -> PaymentKey {
        PaymentRegistry::key([n; 32], [o; 32]).unwrap()
    }

    #[test]
    fn r2_01_empty_registry() {
        let p = TestFile::new();
        let r = PaymentRegistry::create(&p.0).unwrap();
        assert!(r.is_empty());
    }

    #[test]
    fn r2_02_first_payment() {
        let p = TestFile::new();
        let mut r = PaymentRegistry::create(&p.0).unwrap();
        r.record_key(key(1, 2)).unwrap();
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn r2_03_duplicate_payment() {
        let p = TestFile::new();
        let mut r = PaymentRegistry::create(&p.0).unwrap();
        r.record_key(key(1, 2)).unwrap();
        assert_eq!(
            r.record_key(key(1, 2)),
            Err(RegistryError::Duplicate)
        );
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn r2_04_restart_restore() {
        let p = TestFile::new();

        {
            let mut r =
                PaymentRegistry::create(&p.0).unwrap();

            r.record_key(key(1, 2)).unwrap();
        }

        let r = PaymentRegistry::open(&p.0).unwrap();

        assert!(r.contains([1; 32], [2; 32]).unwrap());
    }

    #[test]
    fn r2_05_restart_duplicate() {
        let p = TestFile::new();

        {
            let mut r =
                PaymentRegistry::create(&p.0).unwrap();

            r.record_key(key(1, 2)).unwrap();
        }

        let mut r = PaymentRegistry::open(&p.0).unwrap();

        assert_eq!(
            r.record_key(key(1, 2)),
            Err(RegistryError::Duplicate)
        );
    }

    #[test]
    fn r2_06_distinct_payments() {
        let p = TestFile::new();
        let mut r = PaymentRegistry::create(&p.0).unwrap();
        r.record_key(key(1, 2)).unwrap();
        r.record_key(key(1, 3)).unwrap();
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn r2_07_network_separation() {
        let p = TestFile::new();
        let mut r = PaymentRegistry::create(&p.0).unwrap();
        r.record_key(key(1, 2)).unwrap();
        r.record_key(key(3, 2)).unwrap();
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn r2_08_zero_network() {
        assert_eq!(
            PaymentRegistry::key([0; 32], [2; 32]),
            Err(RegistryError::InvalidIdentity)
        );
    }

    #[test]
    fn r2_09_zero_output() {
        assert_eq!(
            PaymentRegistry::key([1; 32], [0; 32]),
            Err(RegistryError::InvalidIdentity)
        );
    }

    #[test]
    fn r2_10_no_overwrite() {
        let p = TestFile::new();
        let _r = PaymentRegistry::create(&p.0).unwrap();
        assert!(PaymentRegistry::create(&p.0).is_err());
    }

    #[test]
    fn r2_11_exclusive_lock() {
        let p = TestFile::new();
        let _r = PaymentRegistry::create(&p.0).unwrap();
        assert!(PaymentRegistry::open(&p.0).is_err());
    }

    #[test]
    fn r2_12_invalid_header() {
        let p = TestFile::new();
        fs::write(&p.0, b"INVALID!").unwrap();
        assert!(PaymentRegistry::open(&p.0).is_err());
    }

    #[test]
    fn r2_13_partial_record() {
        let p = TestFile::new();
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&[1u8; 63]);
        fs::write(&p.0, bytes).unwrap();
        assert!(PaymentRegistry::open(&p.0).is_err());
    }

    #[test]
    fn r2_14_duplicate_on_disk() {
        let p = TestFile::new();
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&[1u8; 64]);
        bytes.extend_from_slice(&[1u8; 64]);
        fs::write(&p.0, bytes).unwrap();
        assert!(PaymentRegistry::open(&p.0).is_err());
    }

    #[test]
    fn r2_15_invalid_identity_on_disk() {
        let p = TestFile::new();
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&[0u8; 64]);
        fs::write(&p.0, bytes).unwrap();
        assert!(PaymentRegistry::open(&p.0).is_err());
    }

    #[test]
    fn r2_16_append_after_restart() {
        let p = TestFile::new();

        {
            let mut r =
                PaymentRegistry::create(&p.0).unwrap();

            r.record_key(key(1, 2)).unwrap();
        }

        {
            let mut r =
                PaymentRegistry::open(&p.0).unwrap();

            r.record_key(key(1, 3)).unwrap();
        }

        let r = PaymentRegistry::open(&p.0).unwrap();

        assert_eq!(r.len(), 2);
    }

    #[test]
    fn r2_17_duplicate_preserves_file() {
        let p = TestFile::new();
        let mut r = PaymentRegistry::create(&p.0).unwrap();

        r.record_key(key(1, 2)).unwrap();

        let before = r.file.metadata().unwrap().len();

        assert!(r.record_key(key(1, 2)).is_err());

        assert_eq!(
            before,
            r.file.metadata().unwrap().len()
        );
    }

    #[test]
    fn r2_18_missing_file_not_created() {
        let p = TestFile::new();

        assert!(PaymentRegistry::open(&p.0).is_err());
        assert!(!p.0.exists());
    }

    #[test]
    fn r2_19_capacity_limit() {
        let p = TestFile::new();
        let mut r = PaymentRegistry::create(&p.0).unwrap();

        for n in 0..MAX_RECORDS {

            let mut output = [0u8; 32];

            output[..8].copy_from_slice(
                &((n + 1) as u64).to_le_bytes()
            );

            r.entries.insert(PaymentKey {
                network: [1; 32],
                output,
            });
        }

        assert_eq!(
            r.record_key(key(2, 3)),
            Err(RegistryError::Capacity)
        );
    }

    #[test]
    fn r2_20_poisoned_registry_refuses_write() {
        let p = TestFile::new();
        let mut r = PaymentRegistry::create(&p.0).unwrap();

        r.poisoned = true;

        assert_eq!(
            r.record_key(key(1, 2)),
            Err(RegistryError::Poisoned)
        );
    }
}