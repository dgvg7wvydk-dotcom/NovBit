#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

use crate::transaction_intent::Id;

use crate::hybrid_output_r16::{
    CommittedOutput,
    derive_outputs,
};

use crate::hybrid_ledger_r15::{
    HybridOutput,
};

use crate::hybrid_transaction_r14::{
    HybridOwnerView,
};

use novbit_quantum_shield::hybrid_owner_r3::{
    SpendContext,
    SpendAuthorization,
    verify_spend,
};

const DOMAIN: &[u8] =
    b"NOVBIT/HYBRID/TRANSACTION/R17/V1";

const SIGNED_DOMAIN: &[u8] =
    b"NOVBIT/HYBRID/SIGNED/R17/V1";

pub const VERSION: u32 = 1;

pub const MAX_INPUTS: usize = 64;
pub const MAX_OUTPUTS: usize = 64;

pub const PROOF_SIZE: usize = 672;

pub const MAX_ENCODED_SIZE: usize =
    1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionError {
    InvalidContext,
    InvalidCount,
    InvalidInput,
    DuplicateInput,
    InvalidProofLength,
    InvalidFee,
    InvalidSize,
    InvalidId,
    MissingOwner,
    InvalidAuthorization,
    InvalidOutput,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPaymentOutput {
    descriptor: CommittedOutput,
    lower_proof: Vec<u8>,
    upper_proof: Vec<u8>,
}

impl HybridPaymentOutput {

    pub fn new(
        descriptor: CommittedOutput,
        lower_proof: Vec<u8>,
        upper_proof: Vec<u8>,
    ) -> Result<Self, TransactionError> {

        if lower_proof.len() != PROOF_SIZE
            || upper_proof.len() != PROOF_SIZE
        {
            return Err(
                TransactionError::InvalidProofLength
            );
        }

        Ok(Self {
            descriptor,
            lower_proof,
            upper_proof,
        })
    }

    pub fn descriptor(&self) -> CommittedOutput {
        self.descriptor
    }

    pub fn lower_proof(&self) -> &[u8] {
        &self.lower_proof
    }

    pub fn upper_proof(&self) -> &[u8] {
        &self.upper_proof
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridIntent {
    network: Id,
    checkpoint: Id,
    inputs: Vec<Id>,
    outputs: Vec<HybridPaymentOutput>,
    fee: u64,
}

impl HybridIntent {

    pub fn new(
        network: Id,
        checkpoint: Id,
        inputs: Vec<Id>,
        outputs: Vec<HybridPaymentOutput>,
        fee: u64,
    ) -> Result<Self, TransactionError> {

        let value = Self {
            network,
            checkpoint,
            inputs,
            outputs,
            fee,
        };

        value.validate_structure()?;

        Ok(value)
    }

    pub fn validate_structure(
        &self,
    ) -> Result<(), TransactionError> {

        if self.network == [0; 32]
            || self.checkpoint == [0; 32]
        {
            return Err(
                TransactionError::InvalidContext
            );
        }

        if self.inputs.is_empty()
            || self.inputs.len() > MAX_INPUTS
            || self.outputs.is_empty()
            || self.outputs.len() > MAX_OUTPUTS
        {
            return Err(
                TransactionError::InvalidCount
            );
        }

        let mut seen = BTreeSet::new();

        for input in &self.inputs {

            if *input == [0; 32] {
                return Err(
                    TransactionError::InvalidInput
                );
            }

            if !seen.insert(*input) {
                return Err(
                    TransactionError::DuplicateInput
                );
            }
        }

        for output in &self.outputs {

            if output.lower_proof.len() != PROOF_SIZE
                || output.upper_proof.len() != PROOF_SIZE
            {
                return Err(
                    TransactionError::InvalidProofLength
                );
            }
        }

        // Maximum nominal supply in atomic units.
        // Actual fee conservation is checked by
        // the future monetary consensus integration.
        if self.fee > 2_100_000_000_000_000 {
            return Err(
                TransactionError::InvalidFee
            );
        }

        Ok(())
    }

    pub fn inputs(&self) -> &[Id] {
        &self.inputs
    }

    pub fn outputs(&self) -> &[HybridPaymentOutput] {
        &self.outputs
    }

    pub fn fee(&self) -> u64 {
        self.fee
    }

    pub fn canonical_bytes(
        &self,
    ) -> Result<Vec<u8>, TransactionError> {

        self.validate_structure()?;

        let mut bytes = Vec::new();

        bytes.extend_from_slice(DOMAIN);

        bytes.extend_from_slice(
            &VERSION.to_be_bytes()
        );

        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.checkpoint);

        bytes.extend_from_slice(
            &(self.inputs.len() as u32)
                .to_be_bytes()
        );

        for input in &self.inputs {
            bytes.extend_from_slice(input);
        }

        bytes.extend_from_slice(
            &(self.outputs.len() as u32)
                .to_be_bytes()
        );

        for output in &self.outputs {

            bytes.extend_from_slice(
                &output.descriptor.encode()
            );

            bytes.extend_from_slice(
                &output.lower_proof
            );

            bytes.extend_from_slice(
                &output.upper_proof
            );
        }

        bytes.extend_from_slice(
            &self.fee.to_be_bytes()
        );

        if bytes.len() > MAX_ENCODED_SIZE {
            return Err(
                TransactionError::InvalidSize
            );
        }

        Ok(bytes)
    }

    pub fn intent_id(
        &self,
    ) -> Result<Id, TransactionError> {

        let bytes = self.canonical_bytes()?;

        let id: Id =
            Sha256::digest(&bytes).into();

        if id == [0; 32] {
            return Err(
                TransactionError::InvalidId
            );
        }

        Ok(id)
    }

    pub fn output_records(
        &self,
    ) -> Result<Vec<HybridOutput>, TransactionError> {

        let descriptors: Vec<CommittedOutput> =
            self.outputs.iter()
                .map(|output| output.descriptor)
                .collect();

        derive_outputs(
            self.network,
            self.checkpoint,
            self.intent_id()?,
            &descriptors,
        ).map_err(|_| {
            TransactionError::InvalidOutput
        })
    }
}

pub struct HybridSignedTransaction {
    intent: HybridIntent,
    authorizations: Vec<SpendAuthorization>,
}

impl HybridSignedTransaction {

    pub fn new(
        intent: HybridIntent,
        authorizations: Vec<SpendAuthorization>,
    ) -> Result<Self, TransactionError> {

        intent.validate_structure()?;

        if authorizations.len() != intent.inputs.len() {
            return Err(
                TransactionError::InvalidCount
            );
        }

        Ok(Self {
            intent,
            authorizations,
        })
    }

    pub fn intent(&self) -> &HybridIntent {
        &self.intent
    }

    pub fn canonical_bytes(
        &self,
    ) -> Result<Vec<u8>, TransactionError> {

        let intent_bytes =
            self.intent.canonical_bytes()?;

        if self.authorizations.len()
            != self.intent.inputs.len()
        {
            return Err(
                TransactionError::InvalidCount
            );
        }

        let mut bytes = Vec::new();

        bytes.extend_from_slice(SIGNED_DOMAIN);

        bytes.extend_from_slice(
            &(intent_bytes.len() as u32)
                .to_be_bytes()
        );

        bytes.extend_from_slice(&intent_bytes);

        bytes.extend_from_slice(
            &(self.authorizations.len() as u32)
                .to_be_bytes()
        );

        for authorization in &self.authorizations {

            bytes.extend_from_slice(
                &authorization.public.classical
            );

            bytes.extend_from_slice(
                &authorization.public.quantum
            );

            bytes.extend_from_slice(
                &authorization.signature.classical
            );

            bytes.extend_from_slice(
                &authorization.signature.quantum
            );
        }

        if bytes.len() > MAX_ENCODED_SIZE {
            return Err(
                TransactionError::InvalidSize
            );
        }

        Ok(bytes)
    }

    pub fn signed_id(
        &self,
    ) -> Result<Id, TransactionError> {

        let bytes = self.canonical_bytes()?;

        let id: Id =
            Sha256::digest(&bytes).into();

        if id == [0; 32] {
            return Err(
                TransactionError::InvalidId
            );
        }

        Ok(id)
    }

    /// Verifies both signatures against the owner
    /// resolved from the trusted ledger.
    ///
    /// Does not validate monetary proofs or balance.
    pub fn verify_authorization<V: HybridOwnerView>(
        &self,
        expected_network: Id,
        expected_checkpoint: Id,
        ledger: &V,
    ) -> Result<(), TransactionError> {

        self.intent.validate_structure()?;

        if self.intent.network != expected_network
            || self.intent.checkpoint != expected_checkpoint
        {
            return Err(
                TransactionError::InvalidContext
            );
        }

        if self.authorizations.len()
            != self.intent.inputs.len()
        {
            return Err(
                TransactionError::InvalidCount
            );
        }

        let transaction =
            self.intent.intent_id()?;

        for (input, authorization) in
            self.intent.inputs.iter()
                .zip(self.authorizations.iter())
        {

            let owner = ledger.owner_of(input)
                .ok_or(
                    TransactionError::MissingOwner
                )?;

            let context = SpendContext {
                network: expected_network,
                checkpoint: expected_checkpoint,
                transaction,
                input: *input,
                owner: owner.identity(),
            };

            verify_spend(
                &context,
                authorization,
            ).map_err(|_| {
                TransactionError::InvalidAuthorization
            })?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::hybrid_owner_r13::HybridOwner;

    use novbit_quantum_shield::quantum::{
        generate_keys,
    };

    use novbit_quantum_shield::hybrid_owner_r3::{
        authorize_spend,
    };

    struct TestLedger {
        owner: HybridOwner,
    }

    impl HybridOwnerView for TestLedger {

        fn owner_of(
            &self,
            input: &Id,
        ) -> Option<HybridOwner> {

            if *input == [1; 32] {
                Some(self.owner)
            } else {
                None
            }
        }
    }

    fn output(
        owner: u8,
        commitment: u8,
    ) -> HybridPaymentOutput {

        let descriptor =
            CommittedOutput::new(
                HybridOwner::from_identity(
                    [owner; 32]
                ).unwrap(),
                [commitment; 32],
            ).unwrap();

        // Synthetic bytes only.
        // These are not valid monetary proofs.
        HybridPaymentOutput::new(
            descriptor,
            vec![1; PROOF_SIZE],
            vec![2; PROOF_SIZE],
        ).unwrap()
    }

    fn intent() -> HybridIntent {

        HybridIntent::new(
            [90; 32],
            [91; 32],
            vec![[1; 32]],
            vec![output(11, 22)],
            100,
        ).unwrap()
    }

    fn signed_fixture() -> (
        HybridSignedTransaction,
        TestLedger,
    ) {

        let value = intent();

        let (public, secret) =
            generate_keys().unwrap();

        let owner =
            HybridOwner::from_public_key(
                &public
            ).unwrap();

        let context = SpendContext {
            network: value.network,
            checkpoint: value.checkpoint,
            transaction: value.intent_id().unwrap(),
            input: value.inputs[0],
            owner: owner.identity(),
        };

        let authorization = authorize_spend(
            &context,
            &public,
            &secret,
        ).unwrap();

        let signed =
            HybridSignedTransaction::new(
                value,
                vec![authorization],
            ).unwrap();

        (signed, TestLedger { owner })
    }

    fn verify(
        signed: &HybridSignedTransaction,
        ledger: &TestLedger,
    ) -> Result<(), TransactionError> {

        signed.verify_authorization(
            [90; 32],
            [91; 32],
            ledger,
        )
    }

    #[test]
    fn canonical_encoding_deterministic() {

        assert_eq!(
            intent().canonical_bytes().unwrap(),
            intent().canonical_bytes().unwrap(),
        );
    }

    #[test]
    fn valid_hybrid_authorization() {

        let (signed, ledger) = signed_fixture();

        assert_eq!(
            verify(&signed, &ledger),
            Ok(()),
        );
    }

    #[test]
    fn recipient_substitution_rejected() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.intent.outputs[0] =
            output(12, 22);

        assert_eq!(
            verify(&signed, &ledger),
            Err(
                TransactionError::InvalidAuthorization
            ),
        );
    }

    #[test]
    fn commitment_substitution_rejected() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.intent.outputs[0] =
            output(11, 23);

        assert_eq!(
            verify(&signed, &ledger),
            Err(
                TransactionError::InvalidAuthorization
            ),
        );
    }

    #[test]
    fn fee_substitution_rejected() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.intent.fee += 1;

        assert_eq!(
            verify(&signed, &ledger),
            Err(
                TransactionError::InvalidAuthorization
            ),
        );
    }

    #[test]
    fn lower_proof_substitution_rejected() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.intent.outputs[0]
            .lower_proof[0] ^= 1;

        assert_eq!(
            verify(&signed, &ledger),
            Err(
                TransactionError::InvalidAuthorization
            ),
        );
    }

    #[test]
    fn upper_proof_substitution_rejected() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.intent.outputs[0]
            .upper_proof[0] ^= 1;

        assert_eq!(
            verify(&signed, &ledger),
            Err(
                TransactionError::InvalidAuthorization
            ),
        );
    }

    #[test]
    fn classical_signature_required() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.authorizations[0]
            .signature.classical = [0; 64];

        assert_eq!(
            verify(&signed, &ledger),
            Err(
                TransactionError::InvalidAuthorization
            ),
        );
    }

    #[test]
    fn quantum_signature_required() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.authorizations[0]
            .signature.quantum = [0; 3309];

        assert_eq!(
            verify(&signed, &ledger),
            Err(
                TransactionError::InvalidAuthorization
            ),
        );
    }

    #[test]
    fn wrong_network_rejected() {

        let (signed, ledger) =
            signed_fixture();

        assert_eq!(
            signed.verify_authorization(
                [92; 32],
                [91; 32],
                &ledger,
            ),
            Err(
                TransactionError::InvalidContext
            ),
        );
    }

    #[test]
    fn wrong_checkpoint_rejected() {

        let (signed, ledger) =
            signed_fixture();

        assert_eq!(
            signed.verify_authorization(
                [90; 32],
                [93; 32],
                &ledger,
            ),
            Err(
                TransactionError::InvalidContext
            ),
        );
    }

    #[test]
    fn unknown_input_rejected() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.intent.inputs[0] = [9; 32];

        assert_eq!(
            verify(&signed, &ledger),
            Err(TransactionError::MissingOwner),
        );
    }

    #[test]
    fn wrong_owner_rejected() {

        let (signed, mut ledger) =
            signed_fixture();

        ledger.owner =
            HybridOwner::from_identity(
                [77; 32]
            ).unwrap();

        assert_eq!(
            verify(&signed, &ledger),
            Err(
                TransactionError::InvalidAuthorization
            ),
        );
    }

    #[test]
    fn duplicate_input_rejected() {

        let mut value = intent();

        value.inputs.push([1; 32]);

        assert_eq!(
            value.validate_structure(),
            Err(TransactionError::DuplicateInput),
        );
    }

    #[test]
    fn missing_authorization_rejected() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.authorizations.clear();

        assert_eq!(
            verify(&signed, &ledger),
            Err(TransactionError::InvalidCount),
        );
    }

    #[test]
    fn output_insertion_rejected() {

        let (mut signed, ledger) =
            signed_fixture();

        signed.intent.outputs.push(
            output(13, 24)
        );

        assert_eq!(
            verify(&signed, &ledger),
            Err(
                TransactionError::InvalidAuthorization
            ),
        );
    }

    #[test]
    fn invalid_proof_length_rejected() {

        let mut value = intent();

        value.outputs[0].lower_proof.pop();

        assert_eq!(
            value.validate_structure(),
            Err(
                TransactionError::InvalidProofLength
            ),
        );
    }

    #[test]
    fn derived_output_bound_to_intent() {

        let mut value = intent();

        let before =
            value.output_records().unwrap();

        value.fee += 1;

        let after =
            value.output_records().unwrap();

        assert_ne!(
            before[0].id,
            after[0].id,
        );
    }

    #[test]
    fn signature_changes_signed_id() {

        let (mut signed, _) =
            signed_fixture();

        let before =
            signed.signed_id().unwrap();

        signed.authorizations[0]
            .signature.classical[0] ^= 1;

        assert_ne!(
            before,
            signed.signed_id().unwrap(),
        );
    }

    #[test]
    fn signature_does_not_change_intent_id() {

        let (mut signed, _) =
            signed_fixture();

        let before =
            signed.intent.intent_id().unwrap();

        signed.authorizations[0]
            .signature.quantum[0] ^= 1;

        assert_eq!(
            before,
            signed.intent.intent_id().unwrap(),
        );
    }

    #[test]
    fn excessive_fee_rejected() {

        let mut value = intent();

        value.fee = u64::MAX;

        assert_eq!(
            value.validate_structure(),
            Err(TransactionError::InvalidFee),
        );
    }

    #[test]
    fn empty_outputs_rejected() {

        let mut value = intent();

        value.outputs.clear();

        assert_eq!(
            value.validate_structure(),
            Err(TransactionError::InvalidCount),
        );
    }


    #[test]
    fn r32b5lb_roundtrip() {
        let (tx, ledger) = signed_fixture();
        let bytes = tx.canonical_bytes().unwrap();

        let restored =
            HybridSignedTransaction::decode_canonical_r32lb(
                &bytes
            ).unwrap();

        assert_eq!(restored.canonical_bytes().unwrap(), bytes);
        assert_eq!(restored.signed_id(), tx.signed_id());
        assert_eq!(restored.intent().intent_id(), tx.intent().intent_id());

        assert!(restored.verify_authorization(
            [90; 32], [91; 32], &ledger
        ).is_ok());
    }

    #[test]
    fn r32b5lb_truncated() {
        let (tx, _) = signed_fixture();
        let bytes = tx.canonical_bytes().unwrap();

        for n in 0..bytes.len() {
            assert!(
                HybridSignedTransaction::decode_canonical_r32lb(
                    &bytes[..n]
                ).is_err()
            );
        }
    }

    #[test]
    fn r32b5lb_trailing_data() {
        let (tx, _) = signed_fixture();
        let mut bytes = tx.canonical_bytes().unwrap();
        bytes.push(0);

        assert!(
            HybridSignedTransaction::decode_canonical_r32lb(
                &bytes
            ).is_err()
        );
    }

    #[test]
    fn r32b5lb_oversized() {
        assert!(
            HybridSignedTransaction::decode_canonical_r32lb(
                &vec![0; MAX_ENCODED_SIZE + 1]
            ).is_err()
        );
    }

    #[test]
    fn r32b5lb_wrong_domain() {
        let (tx, _) = signed_fixture();
        let mut bytes = tx.canonical_bytes().unwrap();
        bytes[0] ^= 1;

        assert!(
            HybridSignedTransaction::decode_canonical_r32lb(
                &bytes
            ).is_err()
        );
    }

    #[test]
    fn r32b5lb_wrong_intent_length() {
        let (tx, _) = signed_fixture();
        let mut bytes = tx.canonical_bytes().unwrap();
        let offset = SIGNED_DOMAIN.len();

        bytes[offset..offset + 4]
            .copy_from_slice(&u32::MAX.to_be_bytes());

        assert!(
            HybridSignedTransaction::decode_canonical_r32lb(
                &bytes
            ).is_err()
        );
    }

    #[test]
    fn r32b5lb_wrong_input_count() {
        let (tx, _) = signed_fixture();
        let mut bytes = tx.canonical_bytes().unwrap();

        let offset = SIGNED_DOMAIN.len() + 4
            + DOMAIN.len() + 4 + 64;

        bytes[offset..offset + 4]
            .copy_from_slice(&u32::MAX.to_be_bytes());

        assert!(
            HybridSignedTransaction::decode_canonical_r32lb(
                &bytes
            ).is_err()
        );
    }

    #[test]
    fn r32b5lb_classical_forgery() {
        let (tx, ledger) = signed_fixture();
        let mut bytes = tx.canonical_bytes().unwrap();

        let offset = bytes.len() - 3309 - 64;
        bytes[offset] ^= 1;

        let restored =
            HybridSignedTransaction::decode_canonical_r32lb(
                &bytes
            ).unwrap();

        assert!(restored.verify_authorization(
            [90; 32], [91; 32], &ledger
        ).is_err());
    }

    #[test]
    fn r32b5lb_quantum_forgery() {
        let (tx, ledger) = signed_fixture();
        let mut bytes = tx.canonical_bytes().unwrap();

        let offset = bytes.len() - 3309;
        bytes[offset] ^= 1;

        let restored =
            HybridSignedTransaction::decode_canonical_r32lb(
                &bytes
            ).unwrap();

        assert!(restored.verify_authorization(
            [90; 32], [91; 32], &ledger
        ).is_err());
    }

    #[test]
    fn r32b5lb_wrong_network() {
        let (tx, ledger) = signed_fixture();

        let restored =
            HybridSignedTransaction::decode_canonical_r32lb(
                &tx.canonical_bytes().unwrap()
            ).unwrap();

        assert!(restored.verify_authorization(
            [99; 32], [91; 32], &ledger
        ).is_err());
    }
}

// R32B5LB: bounded canonical decoding.
// Decoding alone does not authorize spending.

fn take_r32lb<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    count: usize,
) -> Result<&'a [u8], TransactionError> {
    let end = cursor.checked_add(count)
        .ok_or(TransactionError::InvalidSize)?;
    let value = bytes.get(*cursor..end)
        .ok_or(TransactionError::InvalidSize)?;
    *cursor = end;
    Ok(value)
}

fn array_r32lb<const N: usize>(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<[u8; N], TransactionError> {
    take_r32lb(bytes, cursor, N)?
        .try_into()
        .map_err(|_| TransactionError::InvalidSize)
}

fn count_r32lb(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<usize, TransactionError> {
    Ok(u32::from_be_bytes(
        array_r32lb::<4>(bytes, cursor)?
    ) as usize)
}

impl HybridIntent {
    pub fn decode_canonical_r32lb(
        bytes: &[u8],
    ) -> Result<Self, TransactionError> {
        if bytes.len() > MAX_ENCODED_SIZE {
            return Err(TransactionError::InvalidSize);
        }

        let mut cursor = 0usize;

        if take_r32lb(bytes, &mut cursor, DOMAIN.len())? != DOMAIN {
            return Err(TransactionError::InvalidContext);
        }

        let version = u32::from_be_bytes(
            array_r32lb::<4>(bytes, &mut cursor)?
        );

        if version != VERSION {
            return Err(TransactionError::InvalidContext);
        }

        let network = array_r32lb::<32>(bytes, &mut cursor)?;
        let checkpoint = array_r32lb::<32>(bytes, &mut cursor)?;

        let count = count_r32lb(bytes, &mut cursor)?;

        if count == 0 || count > MAX_INPUTS {
            return Err(TransactionError::InvalidCount);
        }

        let mut inputs = Vec::with_capacity(count);

        for _ in 0..count {
            inputs.push(array_r32lb::<32>(bytes, &mut cursor)?);
        }

        let count = count_r32lb(bytes, &mut cursor)?;

        if count == 0 || count > MAX_OUTPUTS {
            return Err(TransactionError::InvalidCount);
        }

        let mut outputs = Vec::with_capacity(count);

        for _ in 0..count {
            let descriptor = CommittedOutput::decode(
                take_r32lb(
                    bytes,
                    &mut cursor,
                    crate::hybrid_output_r16::OUTPUT_ENCODED_SIZE,
                )?
            ).map_err(|_| TransactionError::InvalidOutput)?;

            let lower = take_r32lb(
                bytes, &mut cursor, PROOF_SIZE
            )?.to_vec();

            let upper = take_r32lb(
                bytes, &mut cursor, PROOF_SIZE
            )?.to_vec();

            outputs.push(HybridPaymentOutput::new(
                descriptor, lower, upper
            )?);
        }

        let fee = u64::from_be_bytes(
            array_r32lb::<8>(bytes, &mut cursor)?
        );

        if cursor != bytes.len() {
            return Err(TransactionError::InvalidSize);
        }

        let value = Self::new(
            network, checkpoint, inputs, outputs, fee
        )?;

        if value.canonical_bytes()?.as_slice() != bytes {
            return Err(TransactionError::InvalidContext);
        }

        Ok(value)
    }
}

impl HybridSignedTransaction {
    pub fn decode_canonical_r32lb(
        bytes: &[u8],
    ) -> Result<Self, TransactionError> {
        use novbit_quantum_shield::quantum::{
            HybridPublicKey,
            HybridSignature,
            PUBLIC_KEY_SIZE,
            QUANTUM_SIGNATURE_SIZE,
        };

        if bytes.len() > MAX_ENCODED_SIZE {
            return Err(TransactionError::InvalidSize);
        }

        let mut cursor = 0usize;

        if take_r32lb(
            bytes, &mut cursor, SIGNED_DOMAIN.len()
        )? != SIGNED_DOMAIN {
            return Err(TransactionError::InvalidContext);
        }

        let length = count_r32lb(bytes, &mut cursor)?;

        let intent = HybridIntent::decode_canonical_r32lb(
            take_r32lb(bytes, &mut cursor, length)?
        )?;

        let count = count_r32lb(bytes, &mut cursor)?;

        if count != intent.inputs().len() || count > MAX_INPUTS {
            return Err(TransactionError::InvalidCount);
        }

        let mut authorizations = Vec::with_capacity(count);

        for _ in 0..count {
            let public = HybridPublicKey {
                classical: array_r32lb::<32>(
                    bytes, &mut cursor
                )?,
                quantum: array_r32lb::<PUBLIC_KEY_SIZE>(
                    bytes, &mut cursor
                )?,
            };

            let signature = HybridSignature {
                classical: array_r32lb::<64>(
                    bytes, &mut cursor
                )?,
                quantum: array_r32lb::<QUANTUM_SIGNATURE_SIZE>(
                    bytes, &mut cursor
                )?,
            };

            authorizations.push(SpendAuthorization {
                public,
                signature,
            });
        }

        if cursor != bytes.len() {
            return Err(TransactionError::InvalidSize);
        }

        let value = Self::new(intent, authorizations)?;

        if value.canonical_bytes()?.as_slice() != bytes {
            return Err(TransactionError::InvalidContext);
        }

        Ok(value)
    }
}
