#![forbid(unsafe_code)]

use crate::transaction_intent::{
    Id,
    TransactionIntent,
    MAX_INPUTS,
};

use novbit_quantum_shield::hybrid_owner_r3::{
    SpendContext,
    SpendAuthorization,
    verify_spend,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationError {
    InvalidContext,
    InvalidIntent,
    InvalidCount,
    InvalidInput,
    DuplicateInput,
    InvalidOwner,
    InvalidSignature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybridResolvedInput {
    pub id: Id,
    pub owner: Id,
}

pub struct AuthorizationContext {
    network: Id,
    checkpoint: Id,
}

impl AuthorizationContext {

    pub fn new(
        network: Id,
        checkpoint: Id,
    ) -> Result<Self, AuthorizationError> {

        if network == [0; 32]
            || checkpoint == [0; 32]
        {
            return Err(
                AuthorizationError::InvalidContext
            );
        }

        Ok(Self {
            network,
            checkpoint,
        })
    }

    pub fn verify_intent(
        &self,
        intent: &TransactionIntent,
        resolved: &[HybridResolvedInput],
        authorizations: &[SpendAuthorization],
    ) -> Result<(), AuthorizationError> {

        intent.validate_structure()
            .map_err(|_| {
                AuthorizationError::InvalidIntent
            })?;

        let transaction = intent.intent_id()
            .map_err(|_| {
                AuthorizationError::InvalidIntent
            })?;

        self.verify_inputs(
            transaction,
            &intent.inputs,
            resolved,
            authorizations,
        )
    }

    fn verify_inputs(
        &self,
        transaction: Id,
        inputs: &[Id],
        resolved: &[HybridResolvedInput],
        authorizations: &[SpendAuthorization],
    ) -> Result<(), AuthorizationError> {

        if transaction == [0; 32] {
            return Err(
                AuthorizationError::InvalidIntent
            );
        }

        if inputs.is_empty()
            || inputs.len() > MAX_INPUTS
            || inputs.len() != resolved.len()
            || inputs.len() != authorizations.len()
        {
            return Err(
                AuthorizationError::InvalidCount
            );
        }

        for (index, input) in inputs.iter().enumerate() {

            if *input == [0; 32]
                || resolved[index].id != *input
            {
                return Err(
                    AuthorizationError::InvalidInput
                );
            }

            if inputs[..index].contains(input) {
                return Err(
                    AuthorizationError::DuplicateInput
                );
            }

            if resolved[index].owner == [0; 32] {
                return Err(
                    AuthorizationError::InvalidOwner
                );
            }

            let context = SpendContext {
                network: self.network,
                checkpoint: self.checkpoint,
                transaction,
                input: *input,
                owner: resolved[index].owner,
            };

            verify_spend(
                &context,
                &authorizations[index],
            ).map_err(|_| {
                AuthorizationError::InvalidSignature
            })?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    use novbit_quantum_shield::quantum::{
        generate_keys,
        key_id,
    };

    use novbit_quantum_shield::hybrid_owner_r3::{
        authorize_spend,
    };

    fn fixture() -> (
        AuthorizationContext,
        HybridResolvedInput,
        SpendAuthorization,
    ) {

        let (public, secret) =
            generate_keys().unwrap();

        let owner = key_id(&public);

        let context =
            AuthorizationContext::new(
                [1; 32],
                [2; 32],
            ).unwrap();

        let resolved = HybridResolvedInput {
            id: [4; 32],
            owner,
        };

        let spend = SpendContext {
            network: [1; 32],
            checkpoint: [2; 32],
            transaction: [3; 32],
            input: [4; 32],
            owner,
        };

        let authorization = authorize_spend(
            &spend,
            &public,
            &secret,
        ).unwrap();

        (context, resolved, authorization)
    }

    #[test]
    fn valid_hybrid_input() {

        let (ctx, input, auth) = fixture();

        assert!(ctx.verify_inputs(
            [3; 32],
            &[input.id],
            &[input],
            &[auth],
        ).is_ok());
    }

    #[test]
    fn missing_authorization() {

        let (ctx, input, _) = fixture();

        assert_eq!(
            ctx.verify_inputs(
                [3; 32],
                &[input.id],
                &[input],
                &[],
            ),
            Err(AuthorizationError::InvalidCount),
        );
    }

    #[test]
    fn wrong_transaction() {

        let (ctx, input, auth) = fixture();

        assert!(ctx.verify_inputs(
            [9; 32],
            &[input.id],
            &[input],
            &[auth],
        ).is_err());
    }

    #[test]
    fn wrong_owner() {

        let (ctx, mut input, auth) = fixture();

        input.owner = [9; 32];

        assert!(ctx.verify_inputs(
            [3; 32],
            &[input.id],
            &[input],
            &[auth],
        ).is_err());
    }

    #[test]
    fn wrong_network() {

        let (_, input, auth) = fixture();

        let ctx = AuthorizationContext::new(
            [9; 32],
            [2; 32],
        ).unwrap();

        assert!(ctx.verify_inputs(
            [3; 32],
            &[input.id],
            &[input],
            &[auth],
        ).is_err());
    }

    #[test]
    fn wrong_checkpoint() {

        let (_, input, auth) = fixture();

        let ctx = AuthorizationContext::new(
            [1; 32],
            [9; 32],
        ).unwrap();

        assert!(ctx.verify_inputs(
            [3; 32],
            &[input.id],
            &[input],
            &[auth],
        ).is_err());
    }

    #[test]
    fn wrong_resolved_input() {

        let (ctx, input, auth) = fixture();

        assert_eq!(
            ctx.verify_inputs(
                [3; 32],
                &[[9; 32]],
                &[input],
                &[auth],
            ),
            Err(AuthorizationError::InvalidInput),
        );
    }

    #[test]
    fn missing_classical_signature() {

        let (ctx, input, mut auth) = fixture();

        auth.signature.classical = [0; 64];

        assert!(ctx.verify_inputs(
            [3; 32],
            &[input.id],
            &[input],
            &[auth],
        ).is_err());
    }

    #[test]
    fn missing_quantum_signature() {

        let (ctx, input, mut auth) = fixture();

        auth.signature.quantum = [0; 3309];

        assert!(ctx.verify_inputs(
            [3; 32],
            &[input.id],
            &[input],
            &[auth],
        ).is_err());
    }

    #[test]
    fn invalid_context() {

        assert!(
            AuthorizationContext::new(
                [0; 32],
                [2; 32],
            ).is_err()
        );

        assert!(
            AuthorizationContext::new(
                [1; 32],
                [0; 32],
            ).is_err()
        );
    }

    #[test]
    fn empty_inputs_rejected() {

        let ctx = AuthorizationContext::new(
            [1; 32],
            [2; 32],
        ).unwrap();

        assert_eq!(
            ctx.verify_inputs(
                [3; 32],
                &[],
                &[],
                &[],
            ),
            Err(AuthorizationError::InvalidCount),
        );
    }
}