#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use novbit_bulletproofs::block::Block;
use novbit_bulletproofs::consensus::ConsensusState;
use novbit_bulletproofs::transaction_intent::Id;

const DOMAIN: &[u8] =
    b"NOVBIT/GUARDIAN/PROOF/CONFLICT/R2";

const MAX_CONFLICTS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictError {
    InvalidContext,
    SameBlock,
    InvalidFirstBlock,
    InvalidSecondBlock,
    InvalidTransaction,
    DuplicateInput,
    Capacity,
    NoConflict,
    StaleContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq,
         PartialOrd, Ord)]
pub struct Conflict {
    input: Id,
    first: Id,
    second: Id,
}

impl Conflict {

    pub fn input(&self) -> Id {
        self.input
    }

    pub fn transactions(&self) -> (Id, Id) {
        (self.first, self.second)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictProof {
    identity: Id,
    checkpoint: Id,
    height: u64,
    first_block: Id,
    second_block: Id,
    conflicts: Vec<Conflict>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recommendation {
    HoldAffectedPaymentForReview,
}

fn index_inputs(
    block: &Block,
) -> Result<BTreeMap<Id, Id>, ConflictError> {

    let mut index = BTreeMap::new();

    for tx in &block.transactions {

        let txid = tx.intent.intent_id()
            .map_err(|_| ConflictError::InvalidTransaction)?;

        for input in &tx.intent.inputs {

            if index.insert(*input, txid).is_some() {
                return Err(ConflictError::DuplicateInput);
            }
        }
    }

    Ok(index)
}

fn compare_inputs(
    first: &BTreeMap<Id, Id>,
    second: &BTreeMap<Id, Id>,
) -> Result<Vec<Conflict>, ConflictError> {

    let mut conflicts = BTreeSet::new();

    for (input, a) in first {

        if let Some(b) = second.get(input) {

            // Identical intent is not a conflicting spend.
            if a == b {
                continue;
            }

            let (left, right) = if a < b {
                (*a, *b)
            } else {
                (*b, *a)
            };

            conflicts.insert(Conflict {
                input: *input,
                first: left,
                second: right,
            });

            if conflicts.len() > MAX_CONFLICTS {
                return Err(ConflictError::Capacity);
            }
        }
    }

    if conflicts.is_empty() {
        return Err(ConflictError::NoConflict);
    }

    Ok(conflicts.into_iter().collect())
}

fn proof_identity(
    checkpoint: Id,
    height: u64,
    first: Id,
    second: Id,
    conflicts: &[Conflict],
) -> Id {

    let (a, b) = if first < second {
        (first, second)
    } else {
        (second, first)
    };

    let mut hash = Sha256::new();

    hash.update(DOMAIN);
    hash.update(checkpoint);
    hash.update(height.to_le_bytes());
    hash.update(a);
    hash.update(b);
    hash.update((conflicts.len() as u64).to_le_bytes());

    for conflict in conflicts {
        hash.update(conflict.input);
        hash.update(conflict.first);
        hash.update(conflict.second);
    }

    hash.finalize().into()
}

pub fn verify_conflict(
    trusted_base: &ConsensusState,
    first: &Block,
    second: &Block,
    now: u64,
) -> Result<ConflictProof, ConflictError> {

    let checkpoint = trusted_base.tip();

    let height = trusted_base.height()
        .checked_add(1)
        .ok_or(ConflictError::InvalidContext)?;

    if checkpoint == [0; 32]
        || first.previous != checkpoint
        || second.previous != checkpoint
        || first.height != height
        || second.height != height
    {
        return Err(ConflictError::InvalidContext);
    }

    if first.hash == second.hash {
        return Err(ConflictError::SameBlock);
    }

    // Both blocks must independently pass the real
    // NOVBIT consensus against the same trusted state.

    let mut state_a = trusted_base.clone();

    state_a.apply_block(first, now)
        .map_err(|_| ConflictError::InvalidFirstBlock)?;

    let mut state_b = trusted_base.clone();

    state_b.apply_block(second, now)
        .map_err(|_| ConflictError::InvalidSecondBlock)?;

    let inputs_a = index_inputs(first)?;
    let inputs_b = index_inputs(second)?;

    let conflicts = compare_inputs(&inputs_a, &inputs_b)?;

    // Retain only inputs that existed in the shared
    // reference ledger before either block was applied.

    let conflicts: Vec<Conflict> = conflicts
        .into_iter()
        .filter(|c| trusted_base.ledger().contains(&c.input))
        .collect();

    if conflicts.is_empty() {
        return Err(ConflictError::NoConflict);
    }

    let (a, b) = if first.hash < second.hash {
        (first.hash, second.hash)
    } else {
        (second.hash, first.hash)
    };

    let identity = proof_identity(
        checkpoint, height, a, b, &conflicts
    );

    Ok(ConflictProof {
        identity,
        checkpoint,
        height,
        first_block: a,
        second_block: b,
        conflicts,
    })
}

impl ConflictProof {

    pub fn identity(&self) -> Id {
        self.identity
    }

    pub fn checkpoint(&self) -> Id {
        self.checkpoint
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn blocks(&self) -> (Id, Id) {
        (self.first_block, self.second_block)
    }

    pub fn conflicts(&self) -> &[Conflict] {
        &self.conflicts
    }

    pub fn affects_transaction(&self, txid: &Id) -> bool {

        self.conflicts.iter().any(|c| {
            &c.first == txid || &c.second == txid
        })
    }

    pub fn recommendation(
        &self,
        local: &ConsensusState,
        txid: &Id,
    ) -> Result<Option<Recommendation>, ConflictError> {

        let tip = local.tip();

        let at_base =
            tip == self.checkpoint
            && local.height().checked_add(1)
                == Some(self.height);

        let at_candidate =
            (tip == self.first_block
                || tip == self.second_block)
            && local.height() == self.height;

        if !at_base && !at_candidate {
            return Err(ConflictError::StaleContext);
        }

        if self.affects_transaction(txid) {

            Ok(Some(
                Recommendation::HoldAffectedPaymentForReview
            ))

        } else {

            // No recommendation does not mean payment
            // authorization or proof of settlement.
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    fn map(items: &[(u8, u8)]) -> BTreeMap<Id, Id> {

        items.iter()
            .map(|(input, tx)| ([*input;32], [*tx;32]))
            .collect()
    }

    fn fixture() -> Vec<Conflict> {

        compare_inputs(
            &map(&[(1, 10)]),
            &map(&[(1, 20)])
        ).unwrap()
    }

    #[test]
    fn conflicting_input_detected() {

        let c = fixture();

        assert_eq!(c.len(), 1);
        assert_eq!(c[0].input(), [1;32]);
    }

    #[test]
    fn identical_intent_not_conflict() {

        assert_eq!(
            compare_inputs(
                &map(&[(1, 10)]),
                &map(&[(1, 10)])
            ),
            Err(ConflictError::NoConflict)
        );
    }

    #[test]
    fn unrelated_inputs_not_conflict() {

        assert_eq!(
            compare_inputs(
                &map(&[(1, 10)]),
                &map(&[(2, 20)])
            ),
            Err(ConflictError::NoConflict)
        );
    }

    #[test]
    fn empty_inputs_not_conflict() {

        assert_eq!(
            compare_inputs(&map(&[]), &map(&[])),
            Err(ConflictError::NoConflict)
        );
    }

    #[test]
    fn symmetric_conflict() {

        assert_eq!(
            compare_inputs(
                &map(&[(1, 10)]),
                &map(&[(1, 20)])
            ),
            compare_inputs(
                &map(&[(1, 20)]),
                &map(&[(1, 10)])
            )
        );
    }

    #[test]
    fn multiple_conflicting_inputs() {

        let result = compare_inputs(
            &map(&[(1, 10), (2, 10)]),
            &map(&[(1, 20), (2, 20)])
        ).unwrap();

        assert_eq!(result.len(), 2);
    }

    #[test]
    fn identical_transaction_excluded() {

        let result = compare_inputs(
            &map(&[(1, 10), (2, 30)]),
            &map(&[(1, 20), (2, 30)])
        ).unwrap();

        assert_eq!(result.len(), 1);
        assert_eq!(result[0].input(), [1;32]);
    }

    #[test]
    fn canonical_transaction_order() {

        assert_eq!(
            fixture()[0].transactions(),
            ([10;32], [20;32])
        );
    }

    #[test]
    fn deterministic_identity() {

        let c = fixture();

        assert_eq!(
            proof_identity([1;32],94,[2;32],[3;32],&c),
            proof_identity([1;32],94,[2;32],[3;32],&c)
        );
    }

    #[test]
    fn symmetric_block_order() {

        let c = fixture();

        assert_eq!(
            proof_identity([1;32],94,[2;32],[3;32],&c),
            proof_identity([1;32],94,[3;32],[2;32],&c)
        );
    }

    #[test]
    fn checkpoint_separation() {

        let c = fixture();

        assert_ne!(
            proof_identity([1;32],94,[2;32],[3;32],&c),
            proof_identity([9;32],94,[2;32],[3;32],&c)
        );
    }

    #[test]
    fn height_separation() {

        let c = fixture();

        assert_ne!(
            proof_identity([1;32],94,[2;32],[3;32],&c),
            proof_identity([1;32],95,[2;32],[3;32],&c)
        );
    }

    #[test]
    fn block_separation() {

        let c = fixture();

        assert_ne!(
            proof_identity([1;32],94,[2;32],[3;32],&c),
            proof_identity([1;32],94,[2;32],[4;32],&c)
        );
    }

    #[test]
    fn input_separation() {

        let first = fixture();

        let second = compare_inputs(
            &map(&[(2, 10)]),
            &map(&[(2, 20)])
        ).unwrap();

        assert_ne!(
            proof_identity([1;32],94,[2;32],[3;32],&first),
            proof_identity([1;32],94,[2;32],[3;32],&second)
        );
    }

    #[test]
    fn affected_transaction_only() {

        let proof = ConflictProof {
            identity: [8;32],
            checkpoint: [1;32],
            height: 94,
            first_block: [2;32],
            second_block: [3;32],
            conflicts: fixture(),
        };

        assert!(proof.affects_transaction(&[10;32]));
        assert!(proof.affects_transaction(&[20;32]));
        assert!(!proof.affects_transaction(&[30;32]));
    }

    #[test]
    fn stale_context_refused() {

        let proof = ConflictProof {
            identity: [8;32],
            checkpoint: [1;32],
            height: 94,
            first_block: [2;32],
            second_block: [3;32],
            conflicts: fixture(),
        };

        let state = ConsensusState::experimental_reference(
            [99;32], 100_000
        ).unwrap();

        assert_eq!(
            proof.recommendation(&state, &[10;32]),
            Err(ConflictError::StaleContext)
        );
    }

    #[test]
    fn invalid_parent_refused() {

        let state = ConsensusState::experimental_reference(
            [1;32], 100_000
        ).unwrap();

        let a = Block::new(
            94,[99;32],100_600,state.next_bits()
        );

        let b = Block::new(
            94,[1;32],100_600,state.next_bits()
        );

        assert_eq!(
            verify_conflict(&state,&a,&b,100_600),
            Err(ConflictError::InvalidContext)
        );
    }

    #[test]
    fn identical_block_refused() {

        let state = ConsensusState::experimental_reference(
            [1;32], 100_000
        ).unwrap();

        let block = Block::new(
            94,[1;32],100_600,state.next_bits()
        );

        assert_eq!(
            verify_conflict(&state,&block,&block,100_600),
            Err(ConflictError::SameBlock)
        );
    }
}