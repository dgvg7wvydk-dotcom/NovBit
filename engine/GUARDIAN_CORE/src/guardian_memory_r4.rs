#![forbid(unsafe_code)]

use novbit_bulletproofs::consensus::ConsensusState;

use crate::guardian_brain_r1::{
    GuardianBrain,
    BrainError,
    SettlementAdvice,
};

use crate::guardian_brain_r2::{
    DefensiveRecord,
    DefensiveStore,
    MemoryError,
};

use crate::guardian_memory_r3::SignedJournal;

use crate::guardian_proof_r1::DefenseProof;
use crate::guardian_proof_r2::ConflictProof;
use crate::guardian_proof_r5::Action;

pub type Id = [u8;32];

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct AnchorHead {
    pub network: Id,
    pub checkpoint: Id,
    pub generation: u64,
    pub digest: Id,
}

impl AnchorHead {

    pub fn valid(&self) -> bool {

        self.network != [0;32]
            && self.checkpoint != [0;32]
            && self.generation > 0
            && self.digest != [0;32]
    }

    pub fn verify_successor(
        &self,
        next: &Self,
    ) -> Result<(),MemoryError> {

        if !self.valid() || !next.valid() {
            return Err(MemoryError::Integrity);
        }

        if self.network != next.network
            || self.checkpoint != next.checkpoint
        {
            return Err(MemoryError::InvalidContext);
        }

        if next.generation < self.generation {
            return Err(MemoryError::Rollback);
        }

        if next.generation == self.generation {

            if self == next {
                return Ok(());
            }

            return Err(
                MemoryError::ConflictingGeneration
            );
        }

        if self.generation.checked_add(1)
            != Some(next.generation)
        {
            return Err(MemoryError::InvalidGeneration);
        }

        if next.digest == self.digest {
            return Err(MemoryError::Integrity);
        }

        Ok(())
    }
}

// Contract for an independently protected anchor.
//
// An implementation backed by the same journal
// does not provide independent rollback protection.
//
// Implementations must provide durable atomic CAS
// and protect the reference against replacement.

pub trait DefensiveAnchor {

    fn load(
        &self,
    ) -> Result<AnchorHead,MemoryError>;

    fn compare_and_advance(
        &mut self,
        expected: AnchorHead,
        next: AnchorHead,
    ) -> Result<(),MemoryError>;
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum PersistentError {
    Brain(BrainError),
    Memory(MemoryError),
    Faulted,
}

impl From<MemoryError> for PersistentError {

    fn from(error: MemoryError) -> Self {
        Self::Memory(error)
    }
}

fn verify_heads(
    journal: AnchorHead,
    anchor: AnchorHead,
) -> Result<(),MemoryError> {

    if !journal.valid() || !anchor.valid() {
        return Err(MemoryError::Integrity);
    }

    if journal.network != anchor.network
        || journal.checkpoint != anchor.checkpoint
    {
        return Err(MemoryError::InvalidContext);
    }

    if journal.generation < anchor.generation {
        return Err(MemoryError::Rollback);
    }

    if journal != anchor {
        return Err(MemoryError::Integrity);
    }

    Ok(())
}

fn journal_head(
    journal: &SignedJournal,
) -> Result<AnchorHead,MemoryError> {

    let record = journal.load()?;

    let (generation,digest) = journal.head()?;

    if generation != record.generation() {
        return Err(MemoryError::Integrity);
    }

    let head = AnchorHead {
        network: record.network(),
        checkpoint: record.checkpoint(),
        generation,
        digest,
    };

    if !head.valid() {
        return Err(MemoryError::Integrity);
    }

    Ok(head)
}

pub struct AnchoredJournal<A: DefensiveAnchor> {
    journal: SignedJournal,
    anchor: A,
    remembered: AnchorHead,
    faulted: bool,
}

impl<A: DefensiveAnchor> AnchoredJournal<A> {

    pub fn open(
        journal: SignedJournal,
        anchor: A,
    ) -> Result<Self,MemoryError> {

        let local = journal_head(&journal)?;
        let external = anchor.load()?;

        verify_heads(local,external)?;

        Ok(Self {
            journal,
            anchor,
            remembered: local,
            faulted: false,
        })
    }

    pub fn head(
        &self,
    ) -> Result<AnchorHead,MemoryError> {

        if self.faulted {
            return Err(MemoryError::Unavailable);
        }

        let local = journal_head(&self.journal)?;

        verify_heads(
            local,
            self.anchor.load()?,
        )?;

        verify_heads(
            local,
            self.remembered,
        )?;

        Ok(local)
    }
}

impl<A: DefensiveAnchor> DefensiveStore
    for AnchoredJournal<A>
{
    fn load(
        &self,
    ) -> Result<DefensiveRecord,MemoryError> {

        let before = self.head()?;

        let record = self.journal.load()?;

        let after = self.head()?;

        verify_heads(before,after)?;

        if record.generation() != after.generation {
            return Err(MemoryError::Integrity);
        }

        record.verify_context(
            after.network,
            after.checkpoint,
        )?;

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

        let old_head = self.head()?;

        // Any partial update leaves this object
        // faulted. No automatic rollback or reset.

        self.faulted = true;

        self.journal.compare_and_store(
            expected,
            next,
        )?;

        let new_head = journal_head(
            &self.journal
        )?;

        old_head.verify_successor(
            &new_head
        )?;

        if new_head.generation != next.generation() {
            return Err(MemoryError::Integrity);
        }

        self.anchor.compare_and_advance(
            old_head,
            new_head,
        )?;

        verify_heads(
            new_head,
            self.anchor.load()?,
        )?;

        verify_heads(
            new_head,
            journal_head(&self.journal)?,
        )?;

        if self.journal.load()? != *next {
            return Err(MemoryError::Integrity);
        }

        self.remembered = new_head;
        self.faulted = false;

        Ok(())
    }
}

pub struct PersistentBrain<A: DefensiveAnchor> {
    brain: GuardianBrain,
    store: AnchoredJournal<A>,
    remembered: DefensiveRecord,
    faulted: std::cell::Cell<bool>,
}

impl<A: DefensiveAnchor> PersistentBrain<A> {

    pub fn open(
        store: AnchoredJournal<A>,
        trusted_network: Id,
        trusted_checkpoint: Id,
        monotonic_seconds: u64,
    ) -> Result<Self,PersistentError> {

        let record = store.load()?;

        record.verify_context(
            trusted_network,
            trusted_checkpoint,
        )?;

        let mut brain = GuardianBrain::new(
            trusted_network,
            trusted_checkpoint,
            monotonic_seconds,
        ).map_err(PersistentError::Brain)?;

        brain.restore_restrictions(
            &record
        )?;

        if brain.export_defensive_record(
            record.generation()
        )? != record {
            return Err(
                MemoryError::Integrity.into()
            );
        }

        Ok(Self {
            brain,
            store,
            remembered: record,
            faulted: std::cell::Cell::new(false),
        })
    }

    fn check_memory(
        &self,
    ) -> Result<(),PersistentError> {

        if self.faulted.get() {
            return Err(PersistentError::Faulted);
        }

        match self.store.load() {

            Ok(record) if record == self.remembered => {
                Ok(())
            }

            Ok(_) => {

                self.faulted.set(true);

                Err(MemoryError::Integrity.into())
            }

            Err(error) => {

                self.faulted.set(true);

                Err(error.into())
            }
        }
    }

    fn persist(
        &mut self,
    ) -> Result<(),PersistentError> {

        self.faulted.set(true);

        if self.store.load()? != self.remembered {
            return Err(
                MemoryError::Integrity.into()
            );
        }

        let current = self.brain.export_defensive_record(
            self.remembered.generation()
        )?;

        if current == self.remembered {
            self.faulted.set(false);
            return Ok(());
        }

        let generation = self.remembered
            .generation()
            .checked_add(1)
            .ok_or(MemoryError::InvalidGeneration)?;

        let next = self.brain.export_defensive_record(
            generation
        )?;

        self.remembered.verify_successor(
            &next
        )?;

        self.store.compare_and_store(
            &self.remembered,
            &next,
        )?;

        if self.store.load()? != next {
            return Err(
                MemoryError::Integrity.into()
            );
        }

        self.remembered = next;
        self.faulted.set(false);

        Ok(())
    }

    pub fn inspect_alert(
        &mut self,
        peer: Id,
        packet: &[u8],
        monotonic_seconds: u64,
    ) -> Result<Action,PersistentError> {

        self.check_memory()?;

        Ok(self.brain.inspect_alert(
            peer,
            packet,
            monotonic_seconds,
        ))
    }

    pub fn observe_reorganization(
        &mut self,
        local: &ConsensusState,
        proof: &DefenseProof,
    ) -> Result<(),PersistentError> {

        self.check_memory()?;

        let result = self.brain
            .observe_reorganization(local,proof);

        // Persist even if observation returned
        // an error after changing defensive state.

        self.persist()?;

        result.map_err(PersistentError::Brain)
    }

    pub fn observe_conflict(
        &mut self,
        local: &ConsensusState,
        proof: &ConflictProof,
        transaction: Id,
    ) -> Result<(),PersistentError> {

        self.check_memory()?;

        let result = self.brain.observe_conflict(
            local,
            proof,
            transaction,
        );

        self.persist()?;

        result.map_err(PersistentError::Brain)
    }

    pub fn settlement_advice(
        &self,
        transaction: Id,
    ) -> Result<SettlementAdvice,PersistentError> {

        if transaction == [0;32] {
            return Err(PersistentError::Brain(
                BrainError::InvalidTransaction
            ));
        }

        let advice = self.brain
            .settlement_advice(transaction)
            .map_err(PersistentError::Brain)?;

        // Preserve the strongest known restrictions
        // even if the storage becomes unavailable.

        let memory_ok = self.check_memory().is_ok();

        if matches!(
            advice,
            SettlementAdvice::Suspended
                | SettlementAdvice::HoldAffectedPayment
        ) {
            return Ok(advice);
        }

        if !memory_ok {
            return Ok(
                SettlementAdvice::ReviewRequired
            );
        }

        // R4 deliberately does not enable settlement.
        // Trusted recovery is not implemented.

        Ok(SettlementAdvice::ReviewRequired)
    }

    pub fn remembered_generation(&self) -> u64 {
        self.remembered.generation()
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    fn head(generation: u64) -> AnchorHead {

        AnchorHead {
            network: [1;32],
            checkpoint: [2;32],
            generation,
            digest: [3;32],
        }
    }

    #[test]
    fn valid_head_accepted() {
        assert!(head(1).valid());
    }

    #[test]
    fn zero_generation_refused() {
        assert!(!head(0).valid());
    }

    #[test]
    fn zero_network_refused() {

        let mut value = head(1);
        value.network = [0;32];

        assert!(!value.valid());
    }

    #[test]
    fn zero_checkpoint_refused() {

        let mut value = head(1);
        value.checkpoint = [0;32];

        assert!(!value.valid());
    }

    #[test]
    fn zero_digest_refused() {

        let mut value = head(1);
        value.digest = [0;32];

        assert!(!value.valid());
    }

    #[test]
    fn matching_heads_accepted() {

        assert_eq!(
            verify_heads(head(1),head(1)),
            Ok(())
        );
    }

    #[test]
    fn journal_rollback_refused() {

        assert_eq!(
            verify_heads(head(1),head(2)),
            Err(MemoryError::Rollback)
        );
    }

    #[test]
    fn journal_ahead_refused() {

        assert_eq!(
            verify_heads(head(2),head(1)),
            Err(MemoryError::Integrity)
        );
    }

    #[test]
    fn different_digest_refused() {

        let mut other = head(1);
        other.digest = [9;32];

        assert_eq!(
            verify_heads(head(1),other),
            Err(MemoryError::Integrity)
        );
    }

    #[test]
    fn different_network_refused() {

        let mut other = head(1);
        other.network = [9;32];

        assert_eq!(
            verify_heads(head(1),other),
            Err(MemoryError::InvalidContext)
        );
    }

    #[test]
    fn different_checkpoint_refused() {

        let mut other = head(1);
        other.checkpoint = [9;32];

        assert_eq!(
            verify_heads(head(1),other),
            Err(MemoryError::InvalidContext)
        );
    }

    #[test]
    fn valid_successor_accepted() {

        let mut next = head(2);
        next.digest = [4;32];

        assert_eq!(
            head(1).verify_successor(&next),
            Ok(())
        );
    }

    #[test]
    fn skipped_generation_refused() {

        let mut next = head(3);
        next.digest = [4;32];

        assert_eq!(
            head(1).verify_successor(&next),
            Err(MemoryError::InvalidGeneration)
        );
    }

    #[test]
    fn successor_rollback_refused() {

        assert_eq!(
            head(2).verify_successor(&head(1)),
            Err(MemoryError::Rollback)
        );
    }

    #[test]
    fn reused_digest_refused() {

        assert_eq!(
            head(1).verify_successor(&head(2)),
            Err(MemoryError::Integrity)
        );
    }

    #[test]
    fn same_generation_replacement_refused() {

        let mut next = head(1);
        next.digest = [4;32];

        assert_eq!(
            head(1).verify_successor(&next),
            Err(MemoryError::ConflictingGeneration)
        );
    }

    #[test]
    fn identical_successor_accepted() {

        assert_eq!(
            head(1).verify_successor(&head(1)),
            Ok(())
        );
    }

    #[test]
    fn maximum_generation_cannot_wrap() {

        assert_eq!(
            head(u64::MAX).verify_successor(&head(1)),
            Err(MemoryError::Rollback)
        );
    }
}