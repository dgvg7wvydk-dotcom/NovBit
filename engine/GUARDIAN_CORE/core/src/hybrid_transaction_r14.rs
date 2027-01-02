#![forbid(unsafe_code)]

use crate::transaction_intent::{
    Id,
    TransactionIntent,
    MAX_INPUTS,
};

use crate::hybrid_owner_r13::{
    HybridOwner,
};

use crate::quantum_authorization_r11::{
    AuthorizationContext,
    HybridResolvedInput,
};

use novbit_quantum_shield::hybrid_owner_r3::{
    SpendAuthorization,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HybridTransactionError {
    InvalidIntent,
    InvalidCount,
    InvalidInput,
    DuplicateInput,
    MissingLedgerOwner,
    InvalidContext,
    InvalidAuthorization,
}

/// Owner resolution must use the consensus ledger.
/// Never resolve ownership from the transaction itself.
pub trait HybridOwnerView {

    fn owner_of(
        &self,
        input: &Id,
    ) -> Option<HybridOwner>;
}

/// Authorization envelope.
/// This is not yet a complete monetary transaction.
pub struct HybridTransaction {
    intent: TransactionIntent,
    authorizations: Vec<SpendAuthorization>,
}

fn validate_input_ids(
    inputs: &[Id],
    authorization_count: usize,
) -> Result<(), HybridTransactionError> {

    if inputs.is_empty()
        || inputs.len() > MAX_INPUTS
        || inputs.len() != authorization_count
    {
        return Err(
            HybridTransactionError::InvalidCount
        );
    }

    for (index, input) in inputs.iter().enumerate() {

        if *input == [0; 32] {
            return Err(
                HybridTransactionError::InvalidInput
            );
        }

        if inputs[..index].contains(input) {
            return Err(
                HybridTransactionError::DuplicateInput
            );
        }
    }

    Ok(())
}

fn resolve_inputs<V: HybridOwnerView>(
    inputs: &[Id],
    authorization_count: usize,
    ledger: &V,
) -> Result<
    Vec<HybridResolvedInput>,
    HybridTransactionError
> {

    validate_input_ids(
        inputs,
        authorization_count,
    )?;

    let mut resolved =
        Vec::with_capacity(inputs.len());

    for input in inputs {

        let owner = ledger.owner_of(input)
            .ok_or(
                HybridTransactionError::MissingLedgerOwner
            )?;

        resolved.push(
            HybridResolvedInput {
                id: *input,
                owner: owner.identity(),
            }
        );
    }

    Ok(resolved)
}

impl HybridTransaction {

    pub fn new(
        intent: TransactionIntent,
        authorizations: Vec<SpendAuthorization>,
    ) -> Result<Self, HybridTransactionError> {

        intent.validate_structure()
            .map_err(|_| {
                HybridTransactionError::InvalidIntent
            })?;

        validate_input_ids(
            &intent.inputs,
            authorizations.len(),
        )?;

        Ok(Self {
            intent,
            authorizations,
        })
    }

    pub fn intent(&self) -> &TransactionIntent {
        &self.intent
    }

    pub fn transaction_id(
        &self,
    ) -> Result<Id, HybridTransactionError> {

        self.intent.intent_id()
            .map_err(|_| {
                HybridTransactionError::InvalidIntent
            })
    }

    pub fn authorization_count(&self) -> usize {
        self.authorizations.len()
    }

    /// Checks ownership authorization only.
    /// Does not validate monetary balance, range proofs,
    /// maturity, fees or double spending across transactions.
    pub fn verify_authorization<V: HybridOwnerView>(
        &self,
        network: Id,
        checkpoint: Id,
        ledger: &V,
    ) -> Result<(), HybridTransactionError> {

        self.intent.validate_structure()
            .map_err(|_| {
                HybridTransactionError::InvalidIntent
            })?;

        let context =
            AuthorizationContext::new(
                network,
                checkpoint,
            ).map_err(|_| {
                HybridTransactionError::InvalidContext
            })?;

        let resolved = resolve_inputs(
            &self.intent.inputs,
            self.authorizations.len(),
            ledger,
        )?;

        context.verify_intent(
            &self.intent,
            &resolved,
            &self.authorizations,
        ).map_err(|_| {
            HybridTransactionError::InvalidAuthorization
        })
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use std::collections::BTreeMap;

    struct TestLedger {
        owners: BTreeMap<Id, HybridOwner>,
    }

    impl HybridOwnerView for TestLedger {

        fn owner_of(
            &self,
            input: &Id,
        ) -> Option<HybridOwner> {

            self.owners.get(input).copied()
        }
    }

    fn ledger() -> TestLedger {

        let mut owners = BTreeMap::new();

        owners.insert(
            [1; 32],
            HybridOwner::from_identity(
                [11; 32]
            ).unwrap(),
        );

        owners.insert(
            [2; 32],
            HybridOwner::from_identity(
                [22; 32]
            ).unwrap(),
        );

        TestLedger { owners }
    }

    #[test]
    fn valid_input_resolution() {

        let resolved = resolve_inputs(
            &[[1; 32]],
            1,
            &ledger(),
        ).unwrap();

        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].id, [1; 32]);
        assert_eq!(resolved[0].owner, [11; 32]);
    }

    #[test]
    fn multiple_owners_resolved() {

        let resolved = resolve_inputs(
            &[[1; 32], [2; 32]],
            2,
            &ledger(),
        ).unwrap();

        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].owner, [11; 32]);
        assert_eq!(resolved[1].owner, [22; 32]);
    }

    #[test]
    fn input_order_preserved() {

        let resolved = resolve_inputs(
            &[[2; 32], [1; 32]],
            2,
            &ledger(),
        ).unwrap();

        assert_eq!(resolved[0].id, [2; 32]);
        assert_eq!(resolved[1].id, [1; 32]);
    }

    #[test]
    fn missing_owner_rejected() {

        assert_eq!(
            resolve_inputs(
                &[[9; 32]],
                1,
                &ledger(),
            ),
            Err(
                HybridTransactionError::MissingLedgerOwner
            ),
        );
    }

    #[test]
    fn partial_resolution_rejected() {

        assert_eq!(
            resolve_inputs(
                &[[1; 32], [9; 32]],
                2,
                &ledger(),
            ),
            Err(
                HybridTransactionError::MissingLedgerOwner
            ),
        );
    }

    #[test]
    fn duplicate_input_rejected() {

        assert_eq!(
            resolve_inputs(
                &[[1; 32], [1; 32]],
                2,
                &ledger(),
            ),
            Err(
                HybridTransactionError::DuplicateInput
            ),
        );
    }

    #[test]
    fn null_input_rejected() {

        assert_eq!(
            resolve_inputs(
                &[[0; 32]],
                1,
                &ledger(),
            ),
            Err(
                HybridTransactionError::InvalidInput
            ),
        );
    }

    #[test]
    fn empty_transaction_rejected() {

        assert_eq!(
            resolve_inputs(
                &[],
                0,
                &ledger(),
            ),
            Err(
                HybridTransactionError::InvalidCount
            ),
        );
    }

    #[test]
    fn missing_authorization_rejected() {

        assert_eq!(
            resolve_inputs(
                &[[1; 32]],
                0,
                &ledger(),
            ),
            Err(
                HybridTransactionError::InvalidCount
            ),
        );
    }

    #[test]
    fn extra_authorization_rejected() {

        assert_eq!(
            resolve_inputs(
                &[[1; 32]],
                2,
                &ledger(),
            ),
            Err(
                HybridTransactionError::InvalidCount
            ),
        );
    }

    #[test]
    fn excessive_inputs_rejected() {

        let inputs =
            vec![[1; 32]; MAX_INPUTS + 1];

        assert_eq!(
            resolve_inputs(
                &inputs,
                inputs.len(),
                &ledger(),
            ),
            Err(
                HybridTransactionError::InvalidCount
            ),
        );
    }

    #[test]
    fn removed_owner_rejected() {

        let mut state = ledger();

        state.owners.remove(&[1; 32]);

        assert_eq!(
            resolve_inputs(
                &[[1; 32]],
                1,
                &state,
            ),
            Err(
                HybridTransactionError::MissingLedgerOwner
            ),
        );
    }
}