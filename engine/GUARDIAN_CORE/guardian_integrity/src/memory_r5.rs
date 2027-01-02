#![forbid(unsafe_code)]

use std::fs::{self,File,OpenOptions,Metadata};
use std::io::{Read,Write};
use std::path::{Path,PathBuf};

use ed25519_dalek::{
    Signature,
    SigningKey,
    Signer,
    VerifyingKey,
};

use crate::{Hash,digest};

use crate::gate_r4::{
    MemoryRecord,
    MemoryError,
    TrustMemory,
};

const MAGIC: &[u8;8] = b"NOVBGM05";

const DOMAIN: &[u8] =
    b"NOVBIT/GUARDIAN/MEMORY/R5";

const BODY_SIZE: usize = 161;
const RECORD_SIZE: usize = BODY_SIZE + 64;

pub const MAX_RECORDS: u64 = 4096;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct JournalEntry {
    pub record: MemoryRecord,
    pub previous: Hash,
    pub context: Hash,
}

fn read_u64(bytes: &[u8]) -> u64 {
    let mut value = [0u8;8];
    value.copy_from_slice(bytes);
    u64::from_le_bytes(value)
}

fn read_hash(bytes: &[u8]) -> Hash {
    let mut value = [0u8;32];
    value.copy_from_slice(bytes);
    value
}

fn encode_body(
    entry: &JournalEntry,
) -> Result<Vec<u8>,MemoryError> {

    if !entry.record.valid()
        || entry.context == [0;32]
    {
        return Err(MemoryError::InvalidRecord);
    }

    let mut body = Vec::with_capacity(BODY_SIZE);

    body.extend_from_slice(MAGIC);
    body.extend_from_slice(&entry.context);

    body.extend_from_slice(
        &entry.record.generation.to_le_bytes()
    );

    body.extend_from_slice(
        &entry.record.policy_id
    );

    body.extend_from_slice(
        &entry.record.policy_epoch.to_le_bytes()
    );

    body.extend_from_slice(
        &entry.record.minimum_version.to_le_bytes()
    );

    match entry.record.manifest_id {

        Some(identity) => {
            body.push(1);
            body.extend_from_slice(&identity);
        }

        None => {
            body.push(0);
            body.extend_from_slice(&[0;32]);
        }
    }

    body.extend_from_slice(&entry.previous);

    if body.len() != BODY_SIZE {
        return Err(MemoryError::InvalidRecord);
    }

    Ok(body)
}

fn signing_message(body: &[u8]) -> Vec<u8> {

    let mut message = Vec::with_capacity(
        DOMAIN.len()+body.len()
    );

    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(body);

    message
}

fn seal(
    entry: &JournalEntry,
    key: &SigningKey,
) -> Result<Vec<u8>,MemoryError> {

    let mut body = encode_body(entry)?;

    let signature = key.sign(
        &signing_message(&body)
    );

    body.extend_from_slice(
        &signature.to_bytes()
    );

    Ok(body)
}

fn open_record(
    bytes: &[u8],
    expected_context: Hash,
    key: &VerifyingKey,
) -> Result<JournalEntry,MemoryError> {

    if bytes.len() != RECORD_SIZE
        || &bytes[..8] != MAGIC
        || key.is_weak()
    {
        return Err(MemoryError::InvalidRecord);
    }

    let context = read_hash(&bytes[8..40]);

    if context != expected_context
        || context == [0;32]
    {
        return Err(MemoryError::InvalidRecord);
    }

    let mut signature_bytes = [0u8;64];

    signature_bytes.copy_from_slice(
        &bytes[BODY_SIZE..]
    );

    let signature =
        Signature::from_bytes(&signature_bytes);

    key.verify_strict(
        &signing_message(&bytes[..BODY_SIZE]),
        &signature,
    ).map_err(
        |_| MemoryError::InvalidRecord
    )?;

    let identity = read_hash(&bytes[97..129]);

    let manifest_id = match bytes[96] {

        0 if identity == [0;32] => None,

        1 if identity != [0;32] => Some(identity),

        _ => {
            return Err(MemoryError::InvalidRecord);
        }
    };

    let record = MemoryRecord {
        generation: read_u64(&bytes[40..48]),
        policy_id: read_hash(&bytes[48..80]),
        policy_epoch: read_u64(&bytes[80..88]),
        minimum_version: read_u64(&bytes[88..96]),
        manifest_id,
    };

    if !record.valid() {
        return Err(MemoryError::InvalidRecord);
    }

    Ok(JournalEntry {
        record,
        previous: read_hash(&bytes[129..161]),
        context,
    })
}

fn validate_transition(
    old: MemoryRecord,
    next: MemoryRecord,
) -> Result<(),MemoryError> {

    if !old.valid() || !next.valid() {
        return Err(MemoryError::InvalidRecord);
    }

    let generation = old.generation.checked_add(1)
        .ok_or(MemoryError::InvalidRecord)?;

    if next.generation != generation
        || next.policy_id != old.policy_id
        || next.policy_epoch != old.policy_epoch
        || next.minimum_version < old.minimum_version
        || next.manifest_id.is_none()
    {
        return Err(MemoryError::Conflict);
    }

    if next.minimum_version == old.minimum_version {

        if let Some(identity) = old.manifest_id {

            if next.manifest_id != Some(identity) {
                return Err(MemoryError::Conflict);
            }
        }
    }

    Ok(())
}

fn forbidden_link(meta: &Metadata) -> bool {

    if meta.file_type().is_symlink() {
        return true;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;

        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }

    false
}

fn check_directory(
    path: &Path,
) -> Result<(),MemoryError> {

    if !path.is_absolute() {
        return Err(MemoryError::InvalidRecord);
    }

    for part in path.components() {

        if matches!(
            part,
            std::path::Component::ParentDir |
            std::path::Component::CurDir
        ) {
            return Err(MemoryError::InvalidRecord);
        }
    }

    for ancestor in path.ancestors() {

        if ancestor.as_os_str().is_empty() {
            continue;
        }

        let meta = fs::symlink_metadata(ancestor)
            .map_err(
                |_| MemoryError::Unavailable
            )?;

        if forbidden_link(&meta) || !meta.is_dir() {
            return Err(MemoryError::InvalidRecord);
        }
    }

    Ok(())
}

fn record_name(generation: u64) -> String {
    format!("record_{:020}.bin",generation)
}

fn read_record_file(
    path: &Path,
) -> Result<Vec<u8>,MemoryError> {

    let meta = fs::symlink_metadata(path)
        .map_err(
            |_| MemoryError::Unavailable
        )?;

    if forbidden_link(&meta)
        || !meta.is_file()
        || meta.len() != RECORD_SIZE as u64
    {
        return Err(MemoryError::InvalidRecord);
    }

    let file = File::open(path)
        .map_err(
            |_| MemoryError::Unavailable
        )?;

    let opened = file.metadata()
        .map_err(
            |_| MemoryError::Unavailable
        )?;

    if !opened.is_file()
        || forbidden_link(&opened)
        || opened.len() != RECORD_SIZE as u64
    {
        return Err(MemoryError::InvalidRecord);
    }

    let mut bytes = Vec::with_capacity(RECORD_SIZE);

    file.take((RECORD_SIZE+1) as u64)
        .read_to_end(&mut bytes)
        .map_err(
            |_| MemoryError::Unavailable
        )?;

    if bytes.len() != RECORD_SIZE {
        return Err(MemoryError::InvalidRecord);
    }

    Ok(bytes)
}

fn write_new_record(
    path: &Path,
    bytes: &[u8],
) -> Result<(),MemoryError> {

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(
            |_| MemoryError::WriteFailed
        )?;

    file.write_all(bytes)
        .map_err(
            |_| MemoryError::WriteFailed
        )?;

    file.sync_all()
        .map_err(
            |_| MemoryError::WriteFailed
        )?;

    Ok(())
}

pub struct JournalMemory {
    root: PathBuf,
    context: Hash,
    key: SigningKey,
}

impl JournalMemory {

    // Explicit initialization only.
    // The directory must not already exist.
    pub fn initialize(
        root: PathBuf,
        context: Hash,
        key: SigningKey,
        initial: MemoryRecord,
    ) -> Result<Self,MemoryError> {

        if !root.is_absolute()
            || context == [0;32]
            || initial.generation != 1
            || !initial.valid()
        {
            return Err(MemoryError::InvalidRecord);
        }

        for part in root.components() {
            if matches!(
                part,
                std::path::Component::ParentDir |
                std::path::Component::CurDir
            ) {
                return Err(MemoryError::InvalidRecord);
            }
        }

        let parent = root.parent()
            .ok_or(MemoryError::InvalidRecord)?;

        check_directory(parent)?;

        fs::create_dir(&root)
            .map_err(
                |_| MemoryError::Conflict
            )?;

        check_directory(&root)?;

        let entry = JournalEntry {
            record: initial,
            previous: [0;32],
            context,
        };

        let bytes = seal(&entry,&key)?;

        write_new_record(
            &root.join(record_name(1)),
            &bytes,
        )?;

        Self::open(root,context,key)
    }

    // Never creates or resets a missing journal.
    pub fn open(
        root: PathBuf,
        context: Hash,
        key: SigningKey,
    ) -> Result<Self,MemoryError> {

        if context == [0;32] {
            return Err(MemoryError::InvalidRecord);
        }

        let memory = Self {
            root,
            context,
            key,
        };

        memory.load()?;

        Ok(memory)
    }

    fn scan(
        &self,
    ) -> Result<(MemoryRecord,Hash),MemoryError> {

        check_directory(&self.root)?;

        let mut count = 0u64;

        for item in fs::read_dir(&self.root)
            .map_err(
                |_| MemoryError::Unavailable
            )?
        {
            let item = item.map_err(
                |_| MemoryError::Unavailable
            )?;

            count = count.checked_add(1)
                .ok_or(MemoryError::InvalidRecord)?;

            if count > MAX_RECORDS {
                return Err(MemoryError::InvalidRecord);
            }

            let name = item.file_name()
                .into_string()
                .map_err(
                    |_| MemoryError::InvalidRecord
                )?;

            if name.len() != 31
                || !name.starts_with("record_")
                || !name.ends_with(".bin")
            {
                return Err(MemoryError::InvalidRecord);
            }

            let generation = name[7..27]
                .parse::<u64>()
                .map_err(
                    |_| MemoryError::InvalidRecord
                )?;

            if generation == 0
                || generation > MAX_RECORDS
                || name != record_name(generation)
            {
                return Err(MemoryError::InvalidRecord);
            }
        }

        if count == 0 {
            return Err(MemoryError::InvalidRecord);
        }

        let public = self.key.verifying_key();

        let mut previous_hash = [0;32];
        let mut previous_record: Option<MemoryRecord> =
            None;

        for generation in 1..=count {

            let path = self.root.join(
                record_name(generation)
            );

            let bytes = read_record_file(&path)?;

            let entry = open_record(
                &bytes,
                self.context,
                &public,
            )?;

            if entry.record.generation != generation
                || entry.previous != previous_hash
            {
                return Err(MemoryError::InvalidRecord);
            }

            if let Some(old) = previous_record {
                validate_transition(
                    old,entry.record
                )?;
            }

            previous_hash = digest(&bytes);
            previous_record = Some(entry.record);
        }

        check_directory(&self.root)?;

        Ok((
            previous_record.ok_or(
                MemoryError::InvalidRecord
            )?,
            previous_hash,
        ))
    }
}

impl TrustMemory for JournalMemory {

    fn load(
        &self,
    ) -> Result<MemoryRecord,MemoryError> {

        let (record,_) = self.scan()?;

        Ok(record)
    }

    fn compare_and_store(
        &mut self,
        expected: MemoryRecord,
        next: MemoryRecord,
    ) -> Result<(),MemoryError> {

        let (current,previous) = self.scan()?;

        if current != expected {
            return Err(MemoryError::Conflict);
        }

        validate_transition(current,next)?;

        if next.generation > MAX_RECORDS {
            return Err(MemoryError::WriteFailed);
        }

        let entry = JournalEntry {
            record: next,
            previous,
            context: self.context,
        };

        let bytes = seal(&entry,&self.key)?;

        write_new_record(
            &self.root.join(
                record_name(next.generation)
            ),
            &bytes,
        )?;

        if self.load()? != next {
            return Err(MemoryError::Conflict);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use std::sync::atomic::{
        AtomicU64,Ordering
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);

    const CONTEXT: Hash = [31;32];

    fn key() -> SigningKey {
        // Synthetic laboratory key only.
        SigningKey::from_bytes(&[17;32])
    }

    fn initial() -> MemoryRecord {

        MemoryRecord {
            generation: 1,
            policy_id: [42;32],
            policy_epoch: 1,
            minimum_version: 1,
            manifest_id: None,
        }
    }

    fn next() -> MemoryRecord {

        MemoryRecord {
            generation: 2,
            policy_id: [42;32],
            policy_epoch: 1,
            minimum_version: 2,
            manifest_id: Some([43;32]),
        }
    }

    struct Fixture(PathBuf);

    impl Fixture {

        fn new() -> Self {

            let path = std::env::temp_dir().join(
                format!(
                    "novbit_guardian_r5_{}_{}_{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(
                            std::time::UNIX_EPOCH
                        ).unwrap().as_nanos(),
                    NEXT.fetch_add(
                        1,Ordering::Relaxed
                    )
                )
            );

            Self(path)
        }

        fn initialize(&self) -> JournalMemory {

            JournalMemory::initialize(
                self.0.clone(),
                CONTEXT,
                key(),
                initial(),
            ).unwrap()
        }
    }

    impl Drop for Fixture {

        fn drop(&mut self) {

            for generation in 1..=3 {

                let _ = fs::remove_file(
                    self.0.join(
                        record_name(generation)
                    )
                );
            }

            let _ = fs::remove_file(
                self.0.join("unknown.bin")
            );

            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn record_roundtrip() {

        let entry = JournalEntry {
            record: initial(),
            previous: [0;32],
            context: CONTEXT,
        };

        let bytes = seal(&entry,&key()).unwrap();

        assert_eq!(bytes.len(),RECORD_SIZE);

        assert_eq!(
            open_record(
                &bytes,
                CONTEXT,
                &key().verifying_key()
            ).unwrap(),
            entry
        );
    }

    #[test]
    fn altered_record_refused() {

        let entry = JournalEntry {
            record: initial(),
            previous: [0;32],
            context: CONTEXT,
        };

        let mut bytes = seal(&entry,&key()).unwrap();

        bytes[88] ^= 1;

        assert_eq!(
            open_record(
                &bytes,
                CONTEXT,
                &key().verifying_key()
            ),
            Err(MemoryError::InvalidRecord)
        );
    }

    #[test]
    fn foreign_context_refused() {

        let entry = JournalEntry {
            record: initial(),
            previous: [0;32],
            context: CONTEXT,
        };

        let bytes = seal(&entry,&key()).unwrap();

        assert!(open_record(
            &bytes,
            [99;32],
            &key().verifying_key()
        ).is_err());
    }

    #[test]
    fn wrong_key_refused() {

        let entry = JournalEntry {
            record: initial(),
            previous: [0;32],
            context: CONTEXT,
        };

        let bytes = seal(&entry,&key()).unwrap();

        let wrong =
            SigningKey::from_bytes(&[18;32]);

        assert!(open_record(
            &bytes,
            CONTEXT,
            &wrong.verifying_key()
        ).is_err());
    }

    #[test]
    fn truncated_record_refused() {

        assert!(open_record(
            &[0;20],
            CONTEXT,
            &key().verifying_key()
        ).is_err());
    }

    #[test]
    fn durable_initialization() {

        let fixture = Fixture::new();
        let memory = fixture.initialize();

        assert_eq!(
            memory.load().unwrap(),
            initial()
        );
    }

    #[test]
    fn reopen_after_commit() {

        let fixture = Fixture::new();

        {
            let mut memory = fixture.initialize();

            memory.compare_and_store(
                initial(),next()
            ).unwrap();
        }

        let restored = JournalMemory::open(
            fixture.0.clone(),
            CONTEXT,
            key(),
        ).unwrap();

        assert_eq!(
            restored.load().unwrap(),
            next()
        );
    }

    #[test]
    fn missing_journal_not_recreated() {

        let fixture = Fixture::new();

        assert!(JournalMemory::open(
            fixture.0.clone(),
            CONTEXT,
            key(),
        ).is_err());

        assert!(!fixture.0.exists());
    }

    #[test]
    fn existing_journal_not_reset() {

        let fixture = Fixture::new();
        let _memory = fixture.initialize();

        assert!(JournalMemory::initialize(
            fixture.0.clone(),
            CONTEXT,
            key(),
            initial(),
        ).is_err());
    }

    #[test]
    fn stale_writer_refused() {

        let fixture = Fixture::new();
        let mut memory = fixture.initialize();

        memory.compare_and_store(
            initial(),next()
        ).unwrap();

        assert_eq!(
            memory.compare_and_store(
                initial(),next()
            ),
            Err(MemoryError::Conflict)
        );
    }

    #[test]
    fn rollback_transition_refused() {

        let mut old = next();
        old.minimum_version = 3;

        let mut proposed = next();
        proposed.generation = 3;

        assert_eq!(
            validate_transition(old,proposed),
            Err(MemoryError::Conflict)
        );
    }

    #[test]
    fn policy_change_refused() {

        let mut proposed = next();
        proposed.policy_id = [99;32];

        assert_eq!(
            validate_transition(
                initial(),proposed
            ),
            Err(MemoryError::Conflict)
        );
    }

    #[test]
    fn conflicting_manifest_refused() {

        let mut proposed = next();

        proposed.generation = 3;
        proposed.manifest_id = Some([99;32]);

        assert_eq!(
            validate_transition(next(),proposed),
            Err(MemoryError::Conflict)
        );
    }

    #[test]
    fn interrupted_write_refused() {

        let fixture = Fixture::new();
        let memory = fixture.initialize();

        fs::write(
            fixture.0.join(record_name(2)),
            b"incomplete",
        ).unwrap();

        assert!(memory.load().is_err());
    }

    #[test]
    fn missing_middle_generation_refused() {

        let fixture = Fixture::new();
        let mut memory = fixture.initialize();

        memory.compare_and_store(
            initial(),next()
        ).unwrap();

        let mut third = next();

        third.generation = 3;
        third.minimum_version = 3;
        third.manifest_id = Some([44;32]);

        memory.compare_and_store(
            next(),third
        ).unwrap();

        fs::remove_file(
            fixture.0.join(record_name(2))
        ).unwrap();

        assert!(memory.load().is_err());
    }

    #[test]
    fn unknown_file_refused() {

        let fixture = Fixture::new();
        let memory = fixture.initialize();

        fs::write(
            fixture.0.join("unknown.bin"),
            b"unknown",
        ).unwrap();

        assert!(memory.load().is_err());
    }

    #[test]
    fn broken_chain_refused() {

        let fixture = Fixture::new();
        let memory = fixture.initialize();

        let entry = JournalEntry {
            record: next(),
            previous: [99;32],
            context: CONTEXT,
        };

        let bytes = seal(&entry,&key()).unwrap();

        fs::write(
            fixture.0.join(record_name(2)),
            bytes,
        ).unwrap();

        assert!(memory.load().is_err());
    }

    #[test]
    fn suffix_rollback_limitation_documented() {

        let fixture = Fixture::new();
        let mut memory = fixture.initialize();

        memory.compare_and_store(
            initial(),next()
        ).unwrap();

        fs::remove_file(
            fixture.0.join(record_name(2))
        ).unwrap();

        // A signed journal alone cannot detect
        // removal of its final valid generation.
        // An independent trusted anchor is needed.

        assert_eq!(
            memory.load().unwrap(),
            initial()
        );
    }
}