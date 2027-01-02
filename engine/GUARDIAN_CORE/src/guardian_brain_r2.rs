#![forbid(unsafe_code)]

use sha2::{Digest,Sha256};
use std::collections::BTreeSet;

pub type Id = [u8;32];

const MAGIC: &[u8;8] = b"NOVBBR02";
const DOMAIN: &[u8] = b"NOVBIT/GUARDIAN/BRAIN/MEMORY/R2";

pub const MAX_HELD: usize = 4096;
const HEADER: usize = 93;
const DIGEST: usize = 32;

pub const MAX_SIZE: usize =
    HEADER + MAX_HELD * 32 + DIGEST;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum MemoryError {
    Format,
    Capacity,
    InvalidContext,
    InvalidGeneration,
    InvalidConfirmations,
    InvalidTransaction,
    Integrity,
    NonCanonical,
    Rollback,
    ConflictingGeneration,
    WeakenedProtection,
    Unavailable,
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct DefensiveRecord {
    network: Id,
    checkpoint: Id,
    generation: u64,
    confirmations: u64,
    suspended: bool,
    held: BTreeSet<Id>,
}

fn digest(bytes: &[u8]) -> Id {

    let mut hash = Sha256::new();

    hash.update(DOMAIN);
    hash.update(bytes);

    hash.finalize().into()
}

impl DefensiveRecord {

    pub fn new(
        network: Id,
        checkpoint: Id,
        generation: u64,
        confirmations: u64,
        suspended: bool,
        held: BTreeSet<Id>,
    ) -> Result<Self,MemoryError> {

        if network == [0;32]
            || checkpoint == [0;32]
        {
            return Err(MemoryError::InvalidContext);
        }

        if generation == 0 {
            return Err(MemoryError::InvalidGeneration);
        }

        if !matches!(
            confirmations,
            6 | 12 | 24 | 48
        ) {
            return Err(
                MemoryError::InvalidConfirmations
            );
        }

        if held.len() > MAX_HELD {
            return Err(MemoryError::Capacity);
        }

        if held.contains(&[0;32]) {
            return Err(
                MemoryError::InvalidTransaction
            );
        }

        Ok(Self {
            network,
            checkpoint,
            generation,
            confirmations,
            suspended,
            held,
        })
    }

    pub fn network(&self) -> Id {
        self.network
    }

    pub fn checkpoint(&self) -> Id {
        self.checkpoint
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn confirmations(&self) -> u64 {
        self.confirmations
    }

    pub fn suspended(&self) -> bool {
        self.suspended
    }

    pub fn held(&self) -> &BTreeSet<Id> {
        &self.held
    }

    pub fn encode(&self) -> Vec<u8> {

        let mut bytes = Vec::with_capacity(
            HEADER + self.held.len()*32 + DIGEST
        );

        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.checkpoint);

        bytes.extend_from_slice(
            &self.generation.to_le_bytes()
        );

        bytes.extend_from_slice(
            &self.confirmations.to_le_bytes()
        );

        bytes.push(u8::from(self.suspended));

        bytes.extend_from_slice(
            &(self.held.len() as u32).to_le_bytes()
        );

        for id in &self.held {
            bytes.extend_from_slice(id);
        }

        let checksum = digest(&bytes);

        bytes.extend_from_slice(&checksum);

        bytes
    }

    pub fn decode(
        bytes: &[u8]
    ) -> Result<Self,MemoryError> {

        if bytes.len() > MAX_SIZE {
            return Err(MemoryError::Capacity);
        }

        if bytes.len() < HEADER + DIGEST {
            return Err(MemoryError::Format);
        }

        if &bytes[..8] != MAGIC {
            return Err(MemoryError::Format);
        }

        let end = bytes.len() - DIGEST;

        if digest(&bytes[..end]).as_slice()
            != &bytes[end..]
        {
            return Err(MemoryError::Integrity);
        }

        let network: Id = bytes[8..40]
            .try_into()
            .map_err(|_| MemoryError::Format)?;

        let checkpoint: Id = bytes[40..72]
            .try_into()
            .map_err(|_| MemoryError::Format)?;

        let generation = u64::from_le_bytes(
            bytes[72..80].try_into()
                .map_err(|_| MemoryError::Format)?
        );

        let confirmations = u64::from_le_bytes(
            bytes[80..88].try_into()
                .map_err(|_| MemoryError::Format)?
        );

        let suspended = match bytes[88] {
            0 => false,
            1 => true,
            _ => return Err(MemoryError::Format),
        };

        let count = u32::from_le_bytes(
            bytes[89..93].try_into()
                .map_err(|_| MemoryError::Format)?
        ) as usize;

        if count > MAX_HELD {
            return Err(MemoryError::Capacity);
        }

        if end != HEADER + count*32 {
            return Err(MemoryError::Format);
        }

        let mut held = BTreeSet::new();

        for chunk in bytes[HEADER..end].chunks_exact(32) {

            let id: Id = chunk.try_into()
                .map_err(|_| MemoryError::Format)?;

            if !held.insert(id) {
                return Err(MemoryError::NonCanonical);
            }
        }

        let record = Self::new(
            network,
            checkpoint,
            generation,
            confirmations,
            suspended,
            held,
        )?;

        if record.encode().as_slice() != bytes {
            return Err(MemoryError::NonCanonical);
        }

        Ok(record)
    }

    pub fn verify_context(
        &self,
        network: Id,
        checkpoint: Id,
    ) -> Result<(),MemoryError> {

        if self.network != network
            || self.checkpoint != checkpoint
        {
            return Err(MemoryError::InvalidContext);
        }

        Ok(())
    }

    pub fn verify_successor(
        &self,
        next: &Self,
    ) -> Result<(),MemoryError> {

        next.verify_context(
            self.network,
            self.checkpoint,
        )?;

        if next.generation < self.generation {
            return Err(MemoryError::Rollback);
        }

        if next.generation == self.generation {

            if next != self {
                return Err(
                    MemoryError::ConflictingGeneration
                );
            }

            return Ok(());
        }

        if self.generation.checked_add(1)
            != Some(next.generation)
        {
            return Err(MemoryError::InvalidGeneration);
        }

        if next.confirmations < self.confirmations
            || (self.suspended && !next.suspended)
            || !self.held.is_subset(&next.held)
        {
            return Err(
                MemoryError::WeakenedProtection
            );
        }

        Ok(())
    }
}

// Storage contract only.
// Authentication and independent anti-rollback
// must be supplied by a reviewed implementation.

pub trait DefensiveStore {

    fn load(
        &self
    ) -> Result<DefensiveRecord,MemoryError>;

    fn compare_and_store(
        &mut self,
        expected: &DefensiveRecord,
        next: &DefensiveRecord,
    ) -> Result<(),MemoryError>;
}

#[cfg(test)]
mod tests {

    use super::*;

    fn record(
        generation: u64,
        confirmations: u64,
        suspended: bool,
        held: BTreeSet<Id>,
    ) -> DefensiveRecord {

        DefensiveRecord::new(
            [1;32],
            [2;32],
            generation,
            confirmations,
            suspended,
            held,
        ).unwrap()
    }

    fn basic() -> DefensiveRecord {
        record(1,6,false,BTreeSet::new())
    }

    #[test]
    fn canonical_roundtrip() {

        let original = basic();

        assert_eq!(
            DefensiveRecord::decode(&original.encode()),
            Ok(original)
        );
    }

    #[test]
    fn suspended_roundtrip() {

        let original =
            record(4,48,true,BTreeSet::new());

        assert!(
            DefensiveRecord::decode(&original.encode())
                .unwrap().suspended()
        );
    }

    #[test]
    fn held_payments_roundtrip() {

        let mut held = BTreeSet::new();

        held.insert([3;32]);
        held.insert([4;32]);

        let original = record(2,24,false,held);

        assert_eq!(
            DefensiveRecord::decode(&original.encode()),
            Ok(original)
        );
    }

    #[test]
    fn damaged_record_refused() {

        let mut bytes = basic().encode();

        bytes[20] ^= 1;

        assert_eq!(
            DefensiveRecord::decode(&bytes),
            Err(MemoryError::Integrity)
        );
    }

    #[test]
    fn truncated_record_refused() {

        let mut bytes = basic().encode();

        bytes.pop();

        assert!(DefensiveRecord::decode(&bytes).is_err());
    }

    #[test]
    fn oversized_record_refused() {

        assert_eq!(
            DefensiveRecord::decode(&vec![0;MAX_SIZE+1]),
            Err(MemoryError::Capacity)
        );
    }

    #[test]
    fn wrong_network_refused() {

        assert_eq!(
            basic().verify_context([9;32],[2;32]),
            Err(MemoryError::InvalidContext)
        );
    }

    #[test]
    fn wrong_checkpoint_refused() {

        assert_eq!(
            basic().verify_context([1;32],[9;32]),
            Err(MemoryError::InvalidContext)
        );
    }

    #[test]
    fn zero_generation_refused() {

        assert_eq!(
            DefensiveRecord::new(
                [1;32],[2;32],0,6,false,
                BTreeSet::new()
            ),
            Err(MemoryError::InvalidGeneration)
        );
    }

    #[test]
    fn invalid_confirmations_refused() {

        assert_eq!(
            DefensiveRecord::new(
                [1;32],[2;32],1,1,false,
                BTreeSet::new()
            ),
            Err(MemoryError::InvalidConfirmations)
        );
    }

    #[test]
    fn rollback_refused() {

        let current =
            record(2,24,false,BTreeSet::new());

        assert_eq!(
            current.verify_successor(&basic()),
            Err(MemoryError::Rollback)
        );
    }

    #[test]
    fn generation_gap_refused() {

        let next =
            record(3,24,false,BTreeSet::new());

        assert_eq!(
            basic().verify_successor(&next),
            Err(MemoryError::InvalidGeneration)
        );
    }

    #[test]
    fn same_generation_conflict_refused() {

        let next =
            record(1,24,false,BTreeSet::new());

        assert_eq!(
            basic().verify_successor(&next),
            Err(MemoryError::ConflictingGeneration)
        );
    }

    #[test]
    fn confirmation_downgrade_refused() {

        let current =
            record(1,48,false,BTreeSet::new());

        let next =
            record(2,6,false,BTreeSet::new());

        assert_eq!(
            current.verify_successor(&next),
            Err(MemoryError::WeakenedProtection)
        );
    }

    #[test]
    fn suspension_removal_refused() {

        let current =
            record(1,48,true,BTreeSet::new());

        let next =
            record(2,48,false,BTreeSet::new());

        assert_eq!(
            current.verify_successor(&next),
            Err(MemoryError::WeakenedProtection)
        );
    }

    #[test]
    fn held_payment_removal_refused() {

        let mut held = BTreeSet::new();

        held.insert([3;32]);

        let current = record(1,24,false,held);

        let next =
            record(2,24,false,BTreeSet::new());

        assert_eq!(
            current.verify_successor(&next),
            Err(MemoryError::WeakenedProtection)
        );
    }

    #[test]
    fn stronger_record_accepted() {

        let next =
            record(2,48,true,BTreeSet::new());

        assert_eq!(
            basic().verify_successor(&next),
            Ok(())
        );
    }

    #[test]
    fn identical_record_accepted() {

        let current = basic();

        assert_eq!(
            current.verify_successor(&current),
            Ok(())
        );
    }
}