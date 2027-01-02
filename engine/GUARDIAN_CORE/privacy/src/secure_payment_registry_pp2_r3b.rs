#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::secure_payment_record_pp2_r3a::{
    RegistryKey,
    RecordContext,
    seal_record,
    open_record,
    RECORD_SIZE,
};

pub type Id = [u8; 32];

const MAGIC: &[u8; 8] = b"NOVBSR03";
const VERSION: u8 = 1;

pub const MAX_RECORDS: usize = 65_536;
pub const HEADER_SIZE: usize = 73;

const DOMAIN: &[u8] =
    b"NOVBIT/SECURE-PAYMENT-REGISTRY/R3B";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureRegistryError {
    Io,
    Busy,
    Format,
    Authentication,
    InvalidIdentity,
    WrongContext,
    Duplicate,
    Capacity,
    UncertainCommit,
    AnchorMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryAnchor {
    pub generation: u64,
    pub digest: Id,
}

fn digest(record: &[u8]) -> Id {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(record);
    hash.finalize().into()
}

fn validate_identity(id: &Id)
    -> Result<(), SecureRegistryError>
{
    if *id == [0; 32] {
        return Err(
            SecureRegistryError::InvalidIdentity
        );
    }

    Ok(())
}

fn make_header(
    network: Id,
    registry: Id,
) -> [u8; HEADER_SIZE] {

    let mut header = [0u8; HEADER_SIZE];

    header[..8].copy_from_slice(MAGIC);
    header[8] = VERSION;
    header[9..41].copy_from_slice(&network);
    header[41..73].copy_from_slice(&registry);

    header
}

pub struct SecurePaymentRegistry {
    file: File,
    key: RegistryKey,
    network: Id,
    registry: Id,
    entries: BTreeMap<Id, Id>,
    anchor: RegistryAnchor,
    poisoned: bool,
}

impl SecurePaymentRegistry {

    pub fn create(
        path: &Path,
        key: RegistryKey,
        network: Id,
        registry: Id,
    ) -> Result<Self, SecureRegistryError> {

        validate_identity(&network)?;
        validate_identity(&registry)?;

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|_| SecureRegistryError::Io)?;

        file.try_lock()
            .map_err(|_| SecureRegistryError::Busy)?;

        let header = make_header(network, registry);

        // First encrypted record authenticates the
        // registry even before any payment is added.
        let context = RecordContext {
            network,
            registry,
            generation: 1,
            previous: [0; 32],
        };

        let sentinel = seal_record(
            &key,
            &context,
            &registry,
            &network,
        ).map_err(
            |_| SecureRegistryError::Authentication
        )?;

        file.write_all(&header)
            .map_err(
                |_| SecureRegistryError::UncertainCommit
            )?;

        file.write_all(&sentinel)
            .map_err(
                |_| SecureRegistryError::UncertainCommit
            )?;

        file.sync_all()
            .map_err(
                |_| SecureRegistryError::UncertainCommit
            )?;

        Ok(Self {
            file,
            key,
            network,
            registry,
            entries: BTreeMap::new(),
            anchor: RegistryAnchor {
                generation: 1,
                digest: digest(&sentinel),
            },
            poisoned: false,
        })
    }

    pub fn open(
        path: &Path,
        key: RegistryKey,
        network: Id,
        registry: Id,
        expected: Option<RegistryAnchor>,
    ) -> Result<Self, SecureRegistryError> {

        validate_identity(&network)?;
        validate_identity(&registry)?;

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| SecureRegistryError::Io)?;

        file.try_lock()
            .map_err(|_| SecureRegistryError::Busy)?;

        let size = file.metadata()
            .map_err(|_| SecureRegistryError::Io)?
            .len();

        let minimum =
            (HEADER_SIZE + RECORD_SIZE) as u64;

        let maximum =
            (HEADER_SIZE
                + (MAX_RECORDS + 1) * RECORD_SIZE)
                as u64;

        if size < minimum
            || size > maximum
            || (size - HEADER_SIZE as u64)
                % RECORD_SIZE as u64 != 0
        {
            return Err(
                SecureRegistryError::Format
            );
        }

        let mut header = [0u8; HEADER_SIZE];

        file.read_exact(&mut header)
            .map_err(|_| SecureRegistryError::Io)?;

        if header != make_header(network, registry) {
            return Err(
                SecureRegistryError::WrongContext
            );
        }

        let count =
            (size - HEADER_SIZE as u64)
            / RECORD_SIZE as u64;

        let mut entries = BTreeMap::new();

        let mut anchor = RegistryAnchor {
            generation: 0,
            digest: [0; 32],
        };

        for generation in 1..=count {

            let mut record = [0u8; RECORD_SIZE];

            file.read_exact(&mut record)
                .map_err(
                    |_| SecureRegistryError::Io
                )?;

            let context = RecordContext {
                network,
                registry,
                generation,
                previous: anchor.digest,
            };

            let plain = open_record(
                &key, &context, &record
            ).map_err(
                |_| SecureRegistryError::Authentication
            )?;

            let output: Id =
                plain[..32].try_into()
                    .map_err(
                        |_| SecureRegistryError::Format
                    )?;

            let recipient: Id =
                plain[32..].try_into()
                    .map_err(
                        |_| SecureRegistryError::Format
                    )?;

            if generation == 1 {

                if output != registry
                    || recipient != network
                {
                    return Err(
                        SecureRegistryError::Authentication
                    );
                }

            } else if entries.insert(
                output, recipient
            ).is_some() {

                return Err(
                    SecureRegistryError::Duplicate
                );
            }

            anchor = RegistryAnchor {
                generation,
                digest: digest(&record),
            };
        }

        let mut extra = [0u8; 1];

        if file.read(&mut extra)
            .map_err(|_| SecureRegistryError::Io)?
            != 0
        {
            return Err(
                SecureRegistryError::Format
            );
        }

        if let Some(expected_anchor) = expected {
            if anchor != expected_anchor {
                return Err(
                    SecureRegistryError::AnchorMismatch
                );
            }
        }

        Ok(Self {
            file,
            key,
            network,
            registry,
            entries,
            anchor,
            poisoned: false,
        })
    }

    fn healthy(&self)
        -> Result<(), SecureRegistryError>
    {
        if self.poisoned {
            return Err(
                SecureRegistryError::UncertainCommit
            );
        }

        Ok(())
    }

    pub fn len(&self)
        -> Result<usize, SecureRegistryError>
    {
        self.healthy()?;
        Ok(self.entries.len())
    }

    pub fn anchor(&self)
        -> Result<RegistryAnchor, SecureRegistryError>
    {
        self.healthy()?;
        Ok(self.anchor)
    }

    pub fn contains(
        &self,
        output: &Id,
    ) -> Result<bool, SecureRegistryError> {

        self.healthy()?;
        validate_identity(output)?;

        Ok(self.entries.contains_key(output))
    }

    pub fn network(&self) -> Id {
        self.network
    }

    // Storage primitive. The bridge must verify
    // the payment before invoking this method.
    pub fn record(
        &mut self,
        output: Id,
        recipient: Id,
    ) -> Result<RegistryAnchor, SecureRegistryError> {

        self.healthy()?;

        validate_identity(&output)?;
        validate_identity(&recipient)?;

        if self.entries.contains_key(&output) {
            return Err(
                SecureRegistryError::Duplicate
            );
        }

        if self.entries.len() >= MAX_RECORDS {
            return Err(
                SecureRegistryError::Capacity
            );
        }

        let context = RecordContext {
            network: self.network,
            registry: self.registry,
            generation: self.anchor.generation + 1,
            previous: self.anchor.digest,
        };

        let record = seal_record(
            &self.key,
            &context,
            &output,
            &recipient,
        ).map_err(
            |_| SecureRegistryError::Authentication
        )?;

        let expected_size =
            HEADER_SIZE as u64
            + self.anchor.generation
                * RECORD_SIZE as u64;

        self.poisoned = true;

        if self.file.seek(SeekFrom::End(0))
            .map_err(
                |_| SecureRegistryError::UncertainCommit
            )? != expected_size
        {
            return Err(
                SecureRegistryError::UncertainCommit
            );
        }

        self.file.write_all(&record)
            .map_err(
                |_| SecureRegistryError::UncertainCommit
            )?;

        self.file.sync_all()
            .map_err(
                |_| SecureRegistryError::UncertainCommit
            )?;

        self.entries.insert(output, recipient);

        self.anchor = RegistryAnchor {
            generation: context.generation,
            digest: digest(&record),
        };

        self.poisoned = false;

        Ok(self.anchor)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use rand_core::{OsRng, RngCore};
    use zeroize::Zeroizing;

    const NETWORK: Id = [1; 32];
    const REGISTRY: Id = [2; 32];
    const OUTPUT: Id = [3; 32];
    const RECIPIENT: Id = [4; 32];

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let mut random = [0u8; 16];

            OsRng.try_fill_bytes(&mut random)
                .unwrap();

            let path = std::env::temp_dir().join(
                format!(
                    "novbit-r3b-{}-{:032x}",
                    std::process::id(),
                    u128::from_le_bytes(random),
                )
            );

            fs::create_dir(&path).unwrap();

            Self(path)
        }

        fn path(&self) -> PathBuf {
            self.0.join("registry.bin")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn key() -> RegistryKey {
        RegistryKey::from_bytes(
            Zeroizing::new([7; 32])
        ).unwrap()
    }

    fn create(dir: &TestDir)
        -> SecurePaymentRegistry
    {
        SecurePaymentRegistry::create(
            &dir.path(),
            key(),
            NETWORK,
            REGISTRY,
        ).unwrap()
    }

    fn reopen(
        dir: &TestDir,
        anchor: Option<RegistryAnchor>,
    ) -> Result<
        SecurePaymentRegistry,
        SecureRegistryError,
    > {
        SecurePaymentRegistry::open(
            &dir.path(),
            key(),
            NETWORK,
            REGISTRY,
            anchor,
        )
    }

    fn populated(dir: &TestDir) -> RegistryAnchor {
        let mut registry = create(dir);

        registry.record(
            OUTPUT, RECIPIENT
        ).unwrap()
    }

    #[test]
    fn r3b_01_create_empty() {
        let dir = TestDir::new();
        let registry = create(&dir);

        assert_eq!(registry.len().unwrap(), 0);
        assert_eq!(
            registry.anchor().unwrap().generation,
            1
        );
    }

    #[test]
    fn r3b_02_record_payment() {
        let dir = TestDir::new();
        let mut registry = create(&dir);

        registry.record(
            OUTPUT, RECIPIENT
        ).unwrap();

        assert_eq!(registry.len().unwrap(), 1);
        assert!(registry.contains(&OUTPUT).unwrap());
    }

    #[test]
    fn r3b_03_duplicate_refused() {
        let dir = TestDir::new();
        let mut registry = create(&dir);

        registry.record(
            OUTPUT, RECIPIENT
        ).unwrap();

        assert_eq!(
            registry.record(OUTPUT, RECIPIENT),
            Err(SecureRegistryError::Duplicate)
        );
    }

    #[test]
    fn r3b_04_duplicate_other_recipient() {
        let dir = TestDir::new();
        let mut registry = create(&dir);

        registry.record(
            OUTPUT, RECIPIENT
        ).unwrap();

        assert_eq!(
            registry.record(OUTPUT, [8; 32]),
            Err(SecureRegistryError::Duplicate)
        );
    }

    #[test]
    fn r3b_05_reopen_payment() {
        let dir = TestDir::new();
        let anchor = populated(&dir);

        let registry = reopen(
            &dir, Some(anchor)
        ).unwrap();

        assert!(registry.contains(&OUTPUT).unwrap());
        assert_eq!(registry.len().unwrap(), 1);
    }

    #[test]
    fn r3b_06_duplicate_after_reopen() {
        let dir = TestDir::new();
        let anchor = populated(&dir);

        let mut registry = reopen(
            &dir, Some(anchor)
        ).unwrap();

        assert_eq!(
            registry.record(OUTPUT, RECIPIENT),
            Err(SecureRegistryError::Duplicate)
        );
    }

    #[test]
    fn r3b_07_wrong_key_empty_registry() {
        let dir = TestDir::new();
        drop(create(&dir));

        let wrong = RegistryKey::from_bytes(
            Zeroizing::new([9; 32])
        ).unwrap();

        assert!(SecurePaymentRegistry::open(
            &dir.path(),
            wrong,
            NETWORK,
            REGISTRY,
            None,
        ).is_err());
    }

    #[test]
    fn r3b_08_wrong_network() {
        let dir = TestDir::new();
        populated(&dir);

        assert!(SecurePaymentRegistry::open(
            &dir.path(),
            key(),
            [9; 32],
            REGISTRY,
            None,
        ).is_err());
    }

    #[test]
    fn r3b_09_wrong_registry() {
        let dir = TestDir::new();
        populated(&dir);

        assert!(SecurePaymentRegistry::open(
            &dir.path(),
            key(),
            NETWORK,
            [9; 32],
            None,
        ).is_err());
    }

    #[test]
    fn r3b_10_ciphertext_modified() {
        let dir = TestDir::new();
        populated(&dir);

        let mut bytes = fs::read(dir.path()).unwrap();

        let last = bytes.len() - 1;
        bytes[last] ^= 1;

        fs::write(dir.path(), bytes).unwrap();

        assert!(reopen(&dir, None).is_err());
    }

    #[test]
    fn r3b_11_partial_record_refused() {
        let dir = TestDir::new();
        populated(&dir);

        let mut bytes = fs::read(dir.path()).unwrap();
        bytes.pop();

        fs::write(dir.path(), bytes).unwrap();

        assert!(reopen(&dir, None).is_err());
    }

    #[test]
    fn r3b_12_extra_byte_refused() {
        let dir = TestDir::new();
        populated(&dir);

        let mut bytes = fs::read(dir.path()).unwrap();
        bytes.push(0);

        fs::write(dir.path(), bytes).unwrap();

        assert!(reopen(&dir, None).is_err());
    }

    #[test]
    fn r3b_13_reordered_records() {
        let dir = TestDir::new();

        let mut registry = create(&dir);

        registry.record(
            OUTPUT, RECIPIENT
        ).unwrap();

        registry.record(
            [5; 32], RECIPIENT
        ).unwrap();

        drop(registry);

        let mut bytes = fs::read(dir.path()).unwrap();

        let start = HEADER_SIZE + RECORD_SIZE;

        for i in 0..RECORD_SIZE {
            bytes.swap(
                start + i,
                start + RECORD_SIZE + i
            );
        }

        fs::write(dir.path(), bytes).unwrap();

        assert!(reopen(&dir, None).is_err());
    }

    #[test]
    fn r3b_14_repeated_ciphertext() {
        let dir = TestDir::new();
        populated(&dir);

        let mut bytes = fs::read(dir.path()).unwrap();

        let last =
            bytes[bytes.len() - RECORD_SIZE..]
                .to_vec();

        bytes.extend_from_slice(&last);

        fs::write(dir.path(), bytes).unwrap();

        assert!(reopen(&dir, None).is_err());
    }

    #[test]
    fn r3b_15_rollback_with_expected_anchor() {
        let dir = TestDir::new();

        let registry = create(&dir);
        let initial = registry.anchor().unwrap();

        drop(registry);

        let old = fs::read(dir.path()).unwrap();

        let mut registry = reopen(
            &dir, Some(initial)
        ).unwrap();

        let anchor = registry.record(
            OUTPUT, RECIPIENT
        ).unwrap();

        drop(registry);

        fs::write(dir.path(), old).unwrap();

        assert!(matches!(
            reopen(&dir, Some(anchor)),
            Err(SecureRegistryError::AnchorMismatch)
        ));
    }

    #[test]
    fn r3b_16_wrong_anchor_digest() {
        let dir = TestDir::new();

        let mut anchor = populated(&dir);
        anchor.digest[0] ^= 1;

        assert!(matches!(
            reopen(&dir, Some(anchor)),
            Err(SecureRegistryError::AnchorMismatch)
        ));
    }

    #[test]
    fn r3b_17_zero_output() {
        let dir = TestDir::new();
        let mut registry = create(&dir);

        assert!(registry.record(
            [0; 32], RECIPIENT
        ).is_err());
    }

    #[test]
    fn r3b_18_zero_recipient() {
        let dir = TestDir::new();
        let mut registry = create(&dir);

        assert!(registry.record(
            OUTPUT, [0; 32]
        ).is_err());
    }

    #[test]
    fn r3b_19_existing_file_not_overwritten() {
        let dir = TestDir::new();
        populated(&dir);

        let before = fs::read(dir.path()).unwrap();

        assert!(SecurePaymentRegistry::create(
            &dir.path(),
            key(),
            NETWORK,
            REGISTRY,
        ).is_err());

        assert_eq!(
            fs::read(dir.path()).unwrap(),
            before
        );
    }

    #[test]
    fn r3b_20_exclusive_lock() {
        let dir = TestDir::new();
        let registry = create(&dir);

        assert!(reopen(&dir, None).is_err());

        drop(registry);

        assert!(reopen(&dir, None).is_ok());
    }

    #[test]
    fn r3b_21_no_plain_payment_identity() {
        let dir = TestDir::new();
        populated(&dir);

        let bytes = fs::read(dir.path()).unwrap();

        assert!(!bytes.windows(32).any(
            |w| w == OUTPUT.as_slice()
        ));

        assert!(!bytes.windows(32).any(
            |w| w == RECIPIENT.as_slice()
        ));
    }

    #[test]
    fn r3b_22_append_after_reopen() {
        let dir = TestDir::new();
        let first = populated(&dir);

        let mut registry = reopen(
            &dir, Some(first)
        ).unwrap();

        let second = registry.record(
            [5; 32], RECIPIENT
        ).unwrap();

        drop(registry);

        let registry = reopen(
            &dir, Some(second)
        ).unwrap();

        assert_eq!(registry.len().unwrap(), 2);
        assert_eq!(second.generation, 3);
    }

    #[test]
    fn r3b_23_duplicate_leaves_disk_unchanged() {
        let dir = TestDir::new();
        let anchor = populated(&dir);

        let before = fs::read(dir.path()).unwrap();

        let mut registry = reopen(
            &dir, Some(anchor)
        ).unwrap();

        assert!(registry.record(
            OUTPUT, RECIPIENT
        ).is_err());

        assert_eq!(
            registry.anchor().unwrap(),
            anchor
        );

        drop(registry);

        assert_eq!(
            fs::read(dir.path()).unwrap(),
            before
        );

        let registry = reopen(
            &dir, Some(anchor)
        ).unwrap();

        assert_eq!(registry.len().unwrap(), 1);
    }

    #[test]
    fn r3b_24_poisoned_registry_refuses_write() {
        let dir = TestDir::new();
        let mut registry = create(&dir);

        registry.poisoned = true;

        assert_eq!(
            registry.record(OUTPUT, RECIPIENT),
            Err(SecureRegistryError::UncertainCommit)
        );

        assert!(registry.anchor().is_err());
        assert!(registry.len().is_err());
    }
}