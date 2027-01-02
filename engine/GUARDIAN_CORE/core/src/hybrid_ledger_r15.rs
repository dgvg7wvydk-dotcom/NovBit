#![forbid(unsafe_code)]

use std::collections::{
    BTreeMap,
    BTreeSet,
};

use crate::transaction_intent::Id;

use crate::hybrid_owner_r13::{
    HybridOwner,
};

use crate::hybrid_transaction_r14::{
    HybridOwnerView,
    HybridTransaction,
};

const MAX_TRANSITION_ITEMS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerError {
    InvalidContext,
    InvalidCount,
    InvalidId,
    DuplicateInput,
    DuplicateOutput,
    UnknownInput,
    ReusedOutput,
    InvalidAuthorization,
    MonetaryValidationRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybridOutput {
    pub id: Id,
    pub owner: HybridOwner,
}

/// Experimental ownership index.
///
/// This index does not represent monetary amounts.
/// It must not be used as an independent monetary ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridLedger {
    network: Id,
    checkpoint: Id,
    active: BTreeMap<Id, HybridOwner>,
    known: BTreeSet<Id>,
}

impl HybridOwnerView for HybridLedger {

    fn owner_of(
        &self,
        input: &Id,
    ) -> Option<HybridOwner> {

        self.active.get(input).copied()
    }
}

impl HybridLedger {

    /// Creates an empty experimental index.
    ///
    /// Historical balances must never be imported
    /// through an unverified public interface.
    pub fn new(
        network: Id,
        checkpoint: Id,
    ) -> Result<Self, LedgerError> {

        if network == [0; 32]
            || checkpoint == [0; 32]
        {
            return Err(
                LedgerError::InvalidContext
            );
        }

        Ok(Self {
            network,
            checkpoint,
            active: BTreeMap::new(),
            known: BTreeSet::new(),
        })
    }

    pub fn contains(
        &self,
        id: &Id,
    ) -> bool {

        self.active.contains_key(id)
    }

    pub fn was_seen(
        &self,
        id: &Id,
    ) -> bool {

        self.known.contains(id)
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn known_count(&self) -> usize {
        self.known.len()
    }

    /// Verifies hybrid signatures using this index.
    ///
    /// Network and checkpoint cannot be supplied
    /// by the spending transaction.
    pub fn verify_authorization(
        &self,
        transaction: &HybridTransaction,
    ) -> Result<(), LedgerError> {

        transaction.verify_authorization(
            self.network,
            self.checkpoint,
            self,
        ).map_err(|_| {
            LedgerError::InvalidAuthorization
        })
    }

    /// Internal ownership transition preparation.
    ///
    /// This does not verify amounts, commitments,
    /// range proofs, fees, maturity or output binding.
    ///
    /// It is intentionally not exposed as a public
    /// monetary state transition.
    fn prepare_transition(
        &self,
        inputs: &[Id],
        outputs: &[HybridOutput],
    ) -> Result<Self, LedgerError> {

        if inputs.is_empty()
            || outputs.is_empty()
            || inputs.len() > MAX_TRANSITION_ITEMS
            || outputs.len() > MAX_TRANSITION_ITEMS
        {
            return Err(
                LedgerError::InvalidCount
            );
        }

        let mut seen_inputs =
            BTreeSet::new();

        let mut seen_outputs =
            BTreeSet::new();

        for input in inputs {

            if *input == [0; 32] {
                return Err(
                    LedgerError::InvalidId
                );
            }

            if !seen_inputs.insert(*input) {
                return Err(
                    LedgerError::DuplicateInput
                );
            }

            if !self.active.contains_key(input) {
                return Err(
                    LedgerError::UnknownInput
                );
            }
        }

        for output in outputs {

            if output.id == [0; 32] {
                return Err(
                    LedgerError::InvalidId
                );
            }

            if !seen_outputs.insert(output.id) {
                return Err(
                    LedgerError::DuplicateOutput
                );
            }

            if self.known.contains(&output.id) {
                return Err(
                    LedgerError::ReusedOutput
                );
            }
        }

        let mut next = self.clone();

        for input in inputs {
            next.active.remove(input);
        }

        for output in outputs {

            next.active.insert(
                output.id,
                output.owner,
            );

            next.known.insert(output.id);
        }

        Ok(next)
    }

    /// Fail-closed integration boundary.
    ///
    /// No state is committed until the actual
    /// consensus monetary validation is integrated.
    pub fn apply_transaction(
        &mut self,
        transaction: &HybridTransaction,
    ) -> Result<(), LedgerError> {

        self.verify_authorization(transaction)?;

        Err(
            LedgerError::MonetaryValidationRequired
        )
    }

    #[cfg(test)]
    fn insert_test_output(
        &mut self,
        output: HybridOutput,
    ) -> Result<(), LedgerError> {

        if output.id == [0; 32] {
            return Err(
                LedgerError::InvalidId
            );
        }

        if self.known.contains(&output.id) {
            return Err(
                LedgerError::ReusedOutput
            );
        }

        self.active.insert(
            output.id,
            output.owner,
        );

        self.known.insert(output.id);

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    fn output(
        id: u8,
        owner: u8,
    ) -> HybridOutput {

        HybridOutput {
            id: [id; 32],
            owner: HybridOwner::from_identity(
                [owner; 32]
            ).unwrap(),
        }
    }

    fn fixture() -> HybridLedger {

        let mut ledger =
            HybridLedger::new(
                [90; 32],
                [91; 32],
            ).unwrap();

        ledger.insert_test_output(
            output(1, 11)
        ).unwrap();

        ledger.insert_test_output(
            output(2, 22)
        ).unwrap();

        ledger
    }

    #[test]
    fn empty_ledger() {

        let ledger =
            HybridLedger::new(
                [90; 32],
                [91; 32],
            ).unwrap();

        assert_eq!(ledger.active_count(), 0);
        assert_eq!(ledger.known_count(), 0);
    }

    #[test]
    fn null_network_rejected() {

        assert_eq!(
            HybridLedger::new(
                [0; 32],
                [91; 32],
            ),
            Err(LedgerError::InvalidContext),
        );
    }

    #[test]
    fn null_checkpoint_rejected() {

        assert_eq!(
            HybridLedger::new(
                [90; 32],
                [0; 32],
            ),
            Err(LedgerError::InvalidContext),
        );
    }

    #[test]
    fn owner_resolved_from_ledger() {

        let ledger = fixture();

        assert_eq!(
            ledger.owner_of(
                &[1; 32]
            ).unwrap().identity(),
            [11; 32],
        );
    }

    #[test]
    fn unknown_owner_absent() {

        assert_eq!(
            fixture().owner_of(&[9; 32]),
            None,
        );
    }

    #[test]
    fn valid_transition_prepared() {

        let ledger = fixture();

        let next = ledger.prepare_transition(
            &[[1; 32]],
            &[output(3, 33)],
        ).unwrap();

        assert!(!next.contains(&[1; 32]));
        assert!(next.contains(&[2; 32]));
        assert!(next.contains(&[3; 32]));

        assert_eq!(next.active_count(), 2);
        assert_eq!(next.known_count(), 3);
    }

    #[test]
    fn original_state_unchanged() {

        let ledger = fixture();

        let before = ledger.clone();

        let _ = ledger.prepare_transition(
            &[[1; 32]],
            &[output(3, 33)],
        ).unwrap();

        assert_eq!(ledger, before);
    }

    #[test]
    fn spent_output_remains_known() {

        let next = fixture().prepare_transition(
            &[[1; 32]],
            &[output(3, 33)],
        ).unwrap();

        assert!(!next.contains(&[1; 32]));
        assert!(next.was_seen(&[1; 32]));
    }

    #[test]
    fn double_spend_rejected() {

        let next = fixture().prepare_transition(
            &[[1; 32]],
            &[output(3, 33)],
        ).unwrap();

        assert_eq!(
            next.prepare_transition(
                &[[1; 32]],
                &[output(4, 44)],
            ),
            Err(LedgerError::UnknownInput),
        );
    }

    #[test]
    fn duplicate_input_rejected() {

        assert_eq!(
            fixture().prepare_transition(
                &[[1; 32], [1; 32]],
                &[output(3, 33)],
            ),
            Err(LedgerError::DuplicateInput),
        );
    }

    #[test]
    fn duplicate_output_rejected() {

        assert_eq!(
            fixture().prepare_transition(
                &[[1; 32]],
                &[
                    output(3, 33),
                    output(3, 44),
                ],
            ),
            Err(LedgerError::DuplicateOutput),
        );
    }

    #[test]
    fn existing_output_rejected() {

        assert_eq!(
            fixture().prepare_transition(
                &[[1; 32]],
                &[output(2, 44)],
            ),
            Err(LedgerError::ReusedOutput),
        );
    }

    #[test]
    fn consumed_id_reuse_rejected() {

        assert_eq!(
            fixture().prepare_transition(
                &[[1; 32]],
                &[output(1, 44)],
            ),
            Err(LedgerError::ReusedOutput),
        );
    }

    #[test]
    fn historical_id_reuse_rejected() {

        let next = fixture().prepare_transition(
            &[[1; 32]],
            &[output(3, 33)],
        ).unwrap();

        assert_eq!(
            next.prepare_transition(
                &[[2; 32]],
                &[output(1, 44)],
            ),
            Err(LedgerError::ReusedOutput),
        );
    }

    #[test]
    fn null_input_rejected() {

        assert_eq!(
            fixture().prepare_transition(
                &[[0; 32]],
                &[output(3, 33)],
            ),
            Err(LedgerError::InvalidId),
        );
    }

    #[test]
    fn null_output_rejected() {

        assert_eq!(
            fixture().prepare_transition(
                &[[1; 32]],
                &[output(0, 33)],
            ),
            Err(LedgerError::InvalidId),
        );
    }

    #[test]
    fn missing_input_preserves_state() {

        let ledger = fixture();

        let before = ledger.clone();

        assert_eq!(
            ledger.prepare_transition(
                &[[1; 32], [9; 32]],
                &[output(3, 33)],
            ),
            Err(LedgerError::UnknownInput),
        );

        assert_eq!(ledger, before);
    }

    #[test]
    fn invalid_output_preserves_state() {

        let ledger = fixture();

        let before = ledger.clone();

        assert_eq!(
            ledger.prepare_transition(
                &[[1; 32]],
                &[
                    output(3, 33),
                    output(2, 44),
                ],
            ),
            Err(LedgerError::ReusedOutput),
        );

        assert_eq!(ledger, before);
    }

    #[test]
    fn empty_inputs_rejected() {

        assert_eq!(
            fixture().prepare_transition(
                &[],
                &[output(3, 33)],
            ),
            Err(LedgerError::InvalidCount),
        );
    }

    #[test]
    fn empty_outputs_rejected() {

        assert_eq!(
            fixture().prepare_transition(
                &[[1; 32]],
                &[],
            ),
            Err(LedgerError::InvalidCount),
        );
    }

    #[test]
    fn excessive_inputs_rejected() {

        let inputs = vec![
            [1; 32];
            MAX_TRANSITION_ITEMS + 1
        ];

        assert_eq!(
            fixture().prepare_transition(
                &inputs,
                &[output(3, 33)],
            ),
            Err(LedgerError::InvalidCount),
        );
    }

    #[test]
    fn excessive_outputs_rejected() {

        let outputs = vec![
            output(3, 33);
            MAX_TRANSITION_ITEMS + 1
        ];

        assert_eq!(
            fixture().prepare_transition(
                &[[1; 32]],
                &outputs,
            ),
            Err(LedgerError::InvalidCount),
        );
    }

    #[test]
    fn multiple_inputs_and_outputs() {

        let next = fixture().prepare_transition(
            &[[1; 32], [2; 32]],
            &[
                output(3, 33),
                output(4, 44),
            ],
        ).unwrap();

        assert_eq!(next.active_count(), 2);
        assert_eq!(next.known_count(), 4);

        assert!(!next.contains(&[1; 32]));
        assert!(!next.contains(&[2; 32]));
        assert!(next.contains(&[3; 32]));
        assert!(next.contains(&[4; 32]));
    }

    #[test]
    fn new_owner_preserved() {

        let next = fixture().prepare_transition(
            &[[1; 32]],
            &[output(3, 55)],
        ).unwrap();

        assert_eq!(
            next.owner_of(
                &[3; 32]
            ).unwrap().identity(),
            [55; 32],
        );
    }
}