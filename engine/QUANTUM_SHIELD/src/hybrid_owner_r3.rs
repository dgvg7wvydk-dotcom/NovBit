#![forbid(unsafe_code)]

use crate::quantum::{
    HybridPublicKey,
    HybridSecretKey,
    HybridSignature,
    key_id,
    sign,
    verify,
};

pub type Id = [u8; 32];

const DOMAIN: &[u8] =
    b"NOVBIT/HYBRID/OWNER/AUTHORIZATION/R3";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendContext {
    pub network: Id,
    pub checkpoint: Id,
    pub transaction: Id,
    pub input: Id,
    pub owner: Id,
}

impl SpendContext {

    pub fn canonical_bytes(
        &self
    ) -> Result<Vec<u8>, &'static str> {

        if self.network == [0; 32]
            || self.checkpoint == [0; 32]
            || self.transaction == [0; 32]
            || self.input == [0; 32]
            || self.owner == [0; 32]
        {
            return Err("invalid spend context");
        }

        let mut bytes = Vec::with_capacity(
            DOMAIN.len() + 160
        );

        bytes.extend_from_slice(DOMAIN);
        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.checkpoint);
        bytes.extend_from_slice(&self.transaction);
        bytes.extend_from_slice(&self.input);
        bytes.extend_from_slice(&self.owner);

        Ok(bytes)
    }
}

pub struct SpendAuthorization {
    pub public: HybridPublicKey,
    pub signature: HybridSignature,
}

pub fn authorize_spend(
    context: &SpendContext,
    public: &HybridPublicKey,
    secret: &HybridSecretKey,
) -> Result<SpendAuthorization, &'static str> {

    if key_id(public) != context.owner {
        return Err("owner mismatch");
    }

    let message = context.canonical_bytes()?;

    let signature = sign(
        public,
        secret,
        &message,
    )?;

    Ok(SpendAuthorization {
        public: public.clone(),
        signature,
    })
}

pub fn verify_spend(
    expected: &SpendContext,
    authorization: &SpendAuthorization,
) -> Result<(), &'static str> {

    let message = expected.canonical_bytes()?;

    if key_id(&authorization.public) != expected.owner {
        return Err("owner mismatch");
    }

    if !verify(
        &authorization.public,
        &message,
        &authorization.signature,
    ) {
        return Err("invalid hybrid authorization");
    }

    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::quantum::generate_keys;

    fn fixture() -> (
        SpendContext,
        SpendAuthorization,
    ) {

        let (public, secret) =
            generate_keys().unwrap();

        let context = SpendContext {
            network: [1; 32],
            checkpoint: [2; 32],
            transaction: [3; 32],
            input: [4; 32],
            owner: key_id(&public),
        };

        let authorization = authorize_spend(
            &context,
            &public,
            &secret,
        ).unwrap();

        (context, authorization)
    }

    #[test]
    fn valid_authorization() {
        let (c, a) = fixture();
        assert!(verify_spend(&c, &a).is_ok());
    }

    #[test]
    fn wrong_network() {
        let (mut c, a) = fixture();
        c.network = [9; 32];
        assert!(verify_spend(&c, &a).is_err());
    }

    #[test]
    fn wrong_checkpoint() {
        let (mut c, a) = fixture();
        c.checkpoint = [9; 32];
        assert!(verify_spend(&c, &a).is_err());
    }

    #[test]
    fn wrong_transaction() {
        let (mut c, a) = fixture();
        c.transaction = [9; 32];
        assert!(verify_spend(&c, &a).is_err());
    }

    #[test]
    fn wrong_input() {
        let (mut c, a) = fixture();
        c.input = [9; 32];
        assert!(verify_spend(&c, &a).is_err());
    }

    #[test]
    fn wrong_owner() {
        let (mut c, a) = fixture();
        c.owner = [9; 32];
        assert!(verify_spend(&c, &a).is_err());
    }

    #[test]
    fn missing_classical_signature() {
        let (c, mut a) = fixture();
        a.signature.classical = [0; 64];
        assert!(verify_spend(&c, &a).is_err());
    }

    #[test]
    fn missing_quantum_signature() {
        let (c, mut a) = fixture();
        a.signature.quantum = [0; 3309];
        assert!(verify_spend(&c, &a).is_err());
    }

    #[test]
    fn modified_quantum_key() {
        let (c, mut a) = fixture();
        a.public.quantum[0] ^= 1;
        assert!(verify_spend(&c, &a).is_err());
    }

    #[test]
    fn zero_context_fields() {

        let (c, a) = fixture();

        for field in 0..5 {

            let mut bad = c.clone();

            match field {
                0 => bad.network = [0; 32],
                1 => bad.checkpoint = [0; 32],
                2 => bad.transaction = [0; 32],
                3 => bad.input = [0; 32],
                _ => bad.owner = [0; 32],
            }

            assert!(verify_spend(&bad, &a).is_err());
        }
    }

    #[test]
    fn signature_substitution() {
        let (c, _) = fixture();
        let (_, other) = fixture();
        assert!(verify_spend(&c, &other).is_err());
    }
}