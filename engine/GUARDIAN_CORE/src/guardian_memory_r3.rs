#![forbid(unsafe_code)]

use std::fs::{self,File,OpenOptions};
use std::io::{Read,Write};
use std::path::{Path,PathBuf};

use sha2::{Digest,Sha256};

use ed25519_dalek::{
    Signature,
    Signer,
    SigningKey,
    VerifyingKey,
};

use crate::guardian_brain_r2::{
    DefensiveRecord,
    DefensiveStore,
    MemoryError,
    MAX_SIZE,
};

pub type Id = [u8;32];

const MAGIC: &[u8;8] = b"NOVBMR03";

const DOMAIN: &[u8] =
    b"NOVBIT/GUARDIAN/MEMORY/JOURNAL/R3";

const HEADER: usize = 44;
const SIGNATURE_SIZE: usize = 64;

const MAX_ENTRY: usize =
    HEADER + MAX_SIZE + SIGNATURE_SIZE;

const MAX_RECORDS: usize = 4096;

fn hash_entry(bytes: &[u8]) -> Id {

    let mut hash = Sha256::new();

    hash.update(DOMAIN);
    hash.update(bytes);

    hash.finalize().into()
}

fn signing_message(body: &[u8]) -> Vec<u8> {

    let mut message = Vec::with_capacity(
        DOMAIN.len() + body.len()
    );

    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(body);

    message
}

fn seal(
    record: &DefensiveRecord,
    previous: Id,
    key: &SigningKey,
) -> Vec<u8> {

    let payload = record.encode();

    let mut body = Vec::with_capacity(
        HEADER + payload.len() + SIGNATURE_SIZE
    );

    body.extend_from_slice(MAGIC);
    body.extend_from_slice(&previous);

    body.extend_from_slice(
        &(payload.len() as u32).to_le_bytes()
    );

    body.extend_from_slice(&payload);

    let signature = key.sign(
        &signing_message(&body)
    );

    body.extend_from_slice(
        &signature.to_bytes()
    );

    body
}

fn open_entry(
    bytes: &[u8],
    expected_previous: Id,
    key: &VerifyingKey,
) -> Result<DefensiveRecord,MemoryError> {

    if bytes.len() > MAX_ENTRY {
        return Err(MemoryError::Capacity);
    }

    if bytes.len() < HEADER + SIGNATURE_SIZE {
        return Err(MemoryError::Format);
    }

    if &bytes[..8] != MAGIC {
        return Err(MemoryError::Format);
    }

    if bytes[8..40] != expected_previous[..] {
        return Err(MemoryError::Integrity);
    }

    let size = u32::from_le_bytes(
        bytes[40..44].try_into()
            .map_err(|_| MemoryError::Format)?
    ) as usize;

    if size > MAX_SIZE {
        return Err(MemoryError::Capacity);
    }

    let end = HEADER.checked_add(size)
        .ok_or(MemoryError::Capacity)?;

    if bytes.len() != end + SIGNATURE_SIZE {
        return Err(MemoryError::Format);
    }

    let raw: [u8;64] = bytes[end..]
        .try_into()
        .map_err(|_| MemoryError::Format)?;

    let signature = Signature::from_bytes(&raw);

    key.verify_strict(
        &signing_message(&bytes[..end]),
        &signature,
    ).map_err(|_| MemoryError::Integrity)?;

    DefensiveRecord::decode(
        &bytes[HEADER..end]
    )
}

fn reject_links(path: &Path)
    -> Result<(),MemoryError>
{
    if !path.is_absolute() {
        return Err(MemoryError::Unavailable);
    }

    for ancestor in path.ancestors() {

        let metadata = fs::symlink_metadata(ancestor)
            .map_err(|_| MemoryError::Unavailable)?;

        if metadata.file_type().is_symlink() {
            return Err(MemoryError::Unavailable);
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;

            if metadata.file_attributes() & 0x400 != 0 {
                return Err(MemoryError::Unavailable);
            }
        }
    }

    Ok(())
}

fn read_bounded(path: &Path)
    -> Result<Vec<u8>,MemoryError>
{
    reject_links(path)?;

    let metadata = fs::metadata(path)
        .map_err(|_| MemoryError::Unavailable)?;

    if !metadata.is_file() {
        return Err(MemoryError::Format);
    }

    if metadata.len() > MAX_ENTRY as u64 {
        return Err(MemoryError::Capacity);
    }

    let file = File::open(path)
        .map_err(|_| MemoryError::Unavailable)?;

    let mut bytes = Vec::new();

    file.take((MAX_ENTRY + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| MemoryError::Unavailable)?;

    if bytes.len() > MAX_ENTRY {
        return Err(MemoryError::Capacity);
    }

    Ok(bytes)
}

fn record_name(generation: u64) -> String {

    format!("record_{:020}.bin",generation)
}

fn write_new(
    root: &Path,
    generation: u64,
    bytes: &[u8],
) -> Result<(),MemoryError> {

    reject_links(root)?;

    let path = root.join(record_name(generation));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|_| MemoryError::Unavailable)?;

    file.write_all(bytes)
        .map_err(|_| MemoryError::Unavailable)?;

    file.sync_all()
        .map_err(|_| MemoryError::Unavailable)?;

    drop(file);

    if read_bounded(&path)? != bytes {
        return Err(MemoryError::Integrity);
    }

    Ok(())
}

pub struct SignedJournal {
    root: PathBuf,
    network: Id,
    checkpoint: Id,
    key: SigningKey,
    remembered: DefensiveRecord,
    remembered_hash: Id,
    faulted: bool,
}

impl SignedJournal {

    pub fn initialize(
        root: PathBuf,
        key: SigningKey,
        initial: DefensiveRecord,
    ) -> Result<Self,MemoryError> {

        if initial.generation() != 1 {
            return Err(
                MemoryError::InvalidGeneration
            );
        }

        if !root.is_absolute() {
            return Err(MemoryError::Unavailable);
        }

        let parent = root.parent()
            .ok_or(MemoryError::Unavailable)?;

        reject_links(parent)?;

        // Explicit initialization only.
        // Never overwrite an existing journal.

        fs::create_dir(&root)
            .map_err(|_| MemoryError::Unavailable)?;

        let bytes = seal(
            &initial,
            [0;32],
            &key,
        );

        write_new(&root,1,&bytes)?;

        let journal = Self {
            root,
            network: initial.network(),
            checkpoint: initial.checkpoint(),
            key,
            remembered: initial,
            remembered_hash: hash_entry(&bytes),
            faulted: false,
        };

        journal.load()?;

        Ok(journal)
    }

    pub fn open(
        root: PathBuf,
        network: Id,
        checkpoint: Id,
        key: SigningKey,
    ) -> Result<Self,MemoryError> {

        let (record,hash) = Self::scan(
            &root,
            network,
            checkpoint,
            &key.verifying_key(),
        )?;

        Ok(Self {
            root,
            network,
            checkpoint,
            key,
            remembered: record,
            remembered_hash: hash,
            faulted: false,
        })
    }

    fn scan(
        root: &Path,
        network: Id,
        checkpoint: Id,
        key: &VerifyingKey,
    ) -> Result<
        (DefensiveRecord,Id),
        MemoryError
    > {

        reject_links(root)?;

        let mut count = 0usize;

        for entry in fs::read_dir(root)
            .map_err(|_| MemoryError::Unavailable)?
        {

            let entry = entry
                .map_err(|_| MemoryError::Unavailable)?;

            count += 1;

            if count > MAX_RECORDS {
                return Err(MemoryError::Capacity);
            }

            let name = entry.file_name();

            let name = name.to_str()
                .ok_or(MemoryError::Format)?;

            if name.len() != 31
                || !name.starts_with("record_")
                || !name.ends_with(".bin")
            {
                return Err(MemoryError::Format);
            }

            let generation = name[7..27]
                .parse::<u64>()
                .map_err(|_| MemoryError::Format)?;

            if record_name(generation) != name {
                return Err(MemoryError::NonCanonical);
            }

            reject_links(&entry.path())?;

            if !entry.file_type()
                .map_err(|_| MemoryError::Unavailable)?
                .is_file()
            {
                return Err(MemoryError::Format);
            }
        }

        if count == 0 {
            return Err(MemoryError::Unavailable);
        }

        let mut previous_hash = [0;32];

        let mut previous_record:
            Option<DefensiveRecord> = None;

        for generation in 1..=count as u64 {

            let path = root.join(
                record_name(generation)
            );

            let bytes = read_bounded(&path)?;

            let record = open_entry(
                &bytes,
                previous_hash,
                key,
            )?;

            record.verify_context(
                network,
                checkpoint,
            )?;

            if record.generation() != generation {
                return Err(
                    MemoryError::InvalidGeneration
                );
            }

            if let Some(old) = &previous_record {
                old.verify_successor(&record)?;
            }

            previous_hash = hash_entry(&bytes);

            previous_record = Some(record);
        }

        Ok((
            previous_record
                .ok_or(MemoryError::Unavailable)?,
            previous_hash,
        ))
    }

    pub fn head(&self)
        -> Result<(u64,Id),MemoryError>
    {
        let record = self.load()?;

        Ok((
            record.generation(),
            self.remembered_hash,
        ))
    }

    // The expected head must come from an
    // independently trusted source.

    pub fn verify_external_head(
        &self,
        generation: u64,
        hash: Id,
    ) -> Result<(),MemoryError> {

        let current = self.head()?;

        if current.0 < generation {
            return Err(MemoryError::Rollback);
        }

        if current != (generation,hash) {
            return Err(MemoryError::Integrity);
        }

        Ok(())
    }
}

impl DefensiveStore for SignedJournal {

    fn load(
        &self
    ) -> Result<DefensiveRecord,MemoryError> {

        if self.faulted {
            return Err(MemoryError::Unavailable);
        }

        let (record,hash) = Self::scan(
            &self.root,
            self.network,
            self.checkpoint,
            &self.key.verifying_key(),
        )?;

        if record.generation()
            < self.remembered.generation()
        {
            return Err(MemoryError::Rollback);
        }

        if record != self.remembered
            || hash != self.remembered_hash
        {
            return Err(MemoryError::Integrity);
        }

        Ok(record)
    }

    fn compare_and_store(
        &mut self,
        expected: &DefensiveRecord,
        next: &DefensiveRecord,
    ) -> Result<(),MemoryError> {

        let current = self.load()?;

        if &current != expected {
            return Err(
                MemoryError::ConflictingGeneration
            );
        }

        current.verify_successor(next)?;

        if next == &current {
            return Ok(());
        }

        if next.generation() > MAX_RECORDS as u64 {
            return Err(MemoryError::Capacity);
        }

        let bytes = seal(
            next,
            self.remembered_hash,
            &self.key,
        );

        self.faulted = true;

        write_new(
            &self.root,
            next.generation(),
            &bytes,
        )?;

        let (stored,hash) = Self::scan(
            &self.root,
            self.network,
            self.checkpoint,
            &self.key.verifying_key(),
        )?;

        if &stored != next
            || hash != hash_entry(&bytes)
        {
            return Err(MemoryError::Integrity);
        }

        self.remembered = stored;
        self.remembered_hash = hash;

        self.faulted = false;

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use std::collections::BTreeSet;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7;32])
    }

    fn record(
        generation: u64,
        confirmations: u64,
        suspended: bool,
    ) -> DefensiveRecord {

        DefensiveRecord::new(
            [1;32],
            [2;32],
            generation,
            confirmations,
            suspended,
            BTreeSet::new(),
        ).unwrap()
    }

    #[test]
    fn signed_record_roundtrip() {

        let k = key();
        let r = record(1,6,false);
        let bytes = seal(&r,[0;32],&k);

        assert_eq!(
            open_entry(
                &bytes,[0;32],&k.verifying_key()
            ),
            Ok(r)
        );
    }

    #[test]
    fn signed_suspension_roundtrip() {

        let k = key();
        let r = record(2,48,true);
        let bytes = seal(&r,[3;32],&k);

        assert!(
            open_entry(
                &bytes,[3;32],&k.verifying_key()
            ).unwrap().suspended()
        );
    }

    #[test]
    fn wrong_signer_refused() {

        let k = key();

        let other =
            SigningKey::from_bytes(&[8;32]);

        let bytes = seal(
            &record(1,6,false),
            [0;32],
            &k,
        );

        assert_eq!(
            open_entry(
                &bytes,[0;32],
                &other.verifying_key()
            ),
            Err(MemoryError::Integrity)
        );
    }

    #[test]
    fn modified_signature_refused() {

        let k = key();

        let mut bytes = seal(
            &record(1,6,false),
            [0;32],
            &k,
        );

        let last = bytes.len()-1;
        bytes[last] ^= 1;

        assert_eq!(
            open_entry(
                &bytes,[0;32],&k.verifying_key()
            ),
            Err(MemoryError::Integrity)
        );
    }

    #[test]
    fn modified_payload_refused() {

        let k = key();

        let mut bytes = seal(
            &record(1,6,false),
            [0;32],
            &k,
        );

        bytes[HEADER+10] ^= 1;

        assert_eq!(
            open_entry(
                &bytes,[0;32],&k.verifying_key()
            ),
            Err(MemoryError::Integrity)
        );
    }

    #[test]
    fn wrong_previous_hash_refused() {

        let k = key();

        let bytes = seal(
            &record(2,24,false),
            [3;32],
            &k,
        );

        assert_eq!(
            open_entry(
                &bytes,[4;32],&k.verifying_key()
            ),
            Err(MemoryError::Integrity)
        );
    }

    #[test]
    fn truncated_entry_refused() {

        let k = key();

        let mut bytes = seal(
            &record(1,6,false),
            [0;32],
            &k,
        );

        bytes.pop();

        assert!(
            open_entry(
                &bytes,[0;32],&k.verifying_key()
            ).is_err()
        );
    }

    #[test]
    fn trailing_bytes_refused() {

        let k = key();

        let mut bytes = seal(
            &record(1,6,false),
            [0;32],
            &k,
        );

        bytes.push(0);

        assert!(
            open_entry(
                &bytes,[0;32],&k.verifying_key()
            ).is_err()
        );
    }

    #[test]
    fn oversized_entry_refused() {

        assert_eq!(
            open_entry(
                &vec![0;MAX_ENTRY+1],
                [0;32],
                &key().verifying_key(),
            ),
            Err(MemoryError::Capacity)
        );
    }

    #[test]
    fn deterministic_entry_hash() {

        let bytes = seal(
            &record(1,6,false),
            [0;32],
            &key(),
        );

        assert_eq!(
            hash_entry(&bytes),
            hash_entry(&bytes)
        );
    }

    #[test]
    fn different_generation_changes_hash() {

        let a = seal(
            &record(1,6,false),
            [0;32],
            &key(),
        );

        let b = seal(
            &record(2,6,false),
            [0;32],
            &key(),
        );

        assert_ne!(
            hash_entry(&a),
            hash_entry(&b)
        );
    }

    #[test]
    fn generation_filename_is_canonical() {

        assert_eq!(
            record_name(1),
            "record_00000000000000000001.bin"
        );
    }

    #[test]
    fn signed_chain_preserves_transition() {

        let k = key();

        let first = record(1,6,false);
        let second = record(2,48,true);

        let a = seal(&first,[0;32],&k);
        let head = hash_entry(&a);

        let b = seal(&second,head,&k);

        let decoded = open_entry(
            &b,head,&k.verifying_key()
        ).unwrap();

        assert_eq!(
            first.verify_successor(&decoded),
            Ok(())
        );
    }

    #[test]
    fn signature_does_not_authorize_downgrade() {

        let k = key();

        let first = record(1,48,true);
        let second = record(2,6,false);

        let bytes = seal(
            &second,[3;32],&k
        );

        let decoded = open_entry(
            &bytes,[3;32],&k.verifying_key()
        ).unwrap();

        assert_eq!(
            first.verify_successor(&decoded),
            Err(MemoryError::WeakenedProtection)
        );
    }

    #[test]
    fn wrong_context_remains_invalid() {

        let k = key();

        let bytes = seal(
            &record(1,6,false),
            [0;32],
            &k,
        );

        let decoded = open_entry(
            &bytes,[0;32],&k.verifying_key()
        ).unwrap();

        assert_eq!(
            decoded.verify_context([9;32],[2;32]),
            Err(MemoryError::InvalidContext)
        );
    }

    #[test]
    fn relative_storage_path_refused() {

        assert_eq!(
            reject_links(Path::new("relative")),
            Err(MemoryError::Unavailable)
        );
    }
}