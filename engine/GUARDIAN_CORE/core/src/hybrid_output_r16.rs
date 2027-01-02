#![forbid(unsafe_code)]

use sha2::{
    Digest,
    Sha256,
};

use crate::transaction_intent::Id;

use crate::hybrid_owner_r13::{
    HybridOwner,
    OWNER_ENCODED_SIZE,
};

use crate::hybrid_ledger_r15::{
    HybridOutput,
};

const OUTPUT_DOMAIN: &[u8] =
    b"NOVBIT/HYBRID/OUTPUT/R16/V1";

const OUTPUT_ID_DOMAIN: &[u8] =
    b"NOVBIT/HYBRID/OUTPUT-ID/R16/V1";

pub const MAX_HYBRID_OUTPUTS: usize = 64;

pub const OUTPUT_ENCODED_SIZE: usize =
    OWNER_ENCODED_SIZE + 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputError {
    InvalidLength,
    InvalidOwner,
    InvalidCommitment,
    InvalidContext,
    InvalidTransaction,
    InvalidIndex,
    InvalidCount,
    InvalidOutputId,
    CommitmentMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommittedOutput {
    owner: HybridOwner,
    commitment: Id,
}

impl CommittedOutput {

    pub fn new(
        owner: HybridOwner,
        commitment: Id,
    ) -> Result<Self, OutputError> {

        if commitment == [0; 32] {
            return Err(
                OutputError::InvalidCommitment
            );
        }

        Ok(Self {
            owner,
            commitment,
        })
    }

    pub fn owner(&self) -> HybridOwner {
        self.owner
    }

    pub fn commitment(&self) -> Id {
        self.commitment
    }

    pub fn encode(
        &self,
    ) -> [u8; OUTPUT_ENCODED_SIZE] {

        let mut bytes =
            [0u8; OUTPUT_ENCODED_SIZE];

        bytes[..OWNER_ENCODED_SIZE]
            .copy_from_slice(
                &self.owner.encode()
            );

        bytes[OWNER_ENCODED_SIZE..]
            .copy_from_slice(
                &self.commitment
            );

        bytes
    }

    pub fn decode(
        bytes: &[u8],
    ) -> Result<Self, OutputError> {

        if bytes.len() != OUTPUT_ENCODED_SIZE {
            return Err(
                OutputError::InvalidLength
            );
        }

        let owner = HybridOwner::decode(
            &bytes[..OWNER_ENCODED_SIZE]
        ).map_err(|_| {
            OutputError::InvalidOwner
        })?;

        let mut commitment = [0u8; 32];

        commitment.copy_from_slice(
            &bytes[OWNER_ENCODED_SIZE..]
        );

        Self::new(owner, commitment)
    }

    pub fn digest(&self) -> Id {

        let mut hasher = Sha256::new();

        hasher.update(OUTPUT_DOMAIN);

        hasher.update(self.encode());

        hasher.finalize().into()
    }

    pub fn verify_digest(
        &self,
        expected: Id,
    ) -> Result<(), OutputError> {

        if self.digest() != expected {
            return Err(
                OutputError::CommitmentMismatch
            );
        }

        Ok(())
    }

    pub fn output_id(
        &self,
        network: Id,
        checkpoint: Id,
        transaction: Id,
        index: u32,
    ) -> Result<Id, OutputError> {

        if network == [0; 32]
            || checkpoint == [0; 32]
        {
            return Err(
                OutputError::InvalidContext
            );
        }

        if transaction == [0; 32] {
            return Err(
                OutputError::InvalidTransaction
            );
        }

        if index as usize >= MAX_HYBRID_OUTPUTS {
            return Err(
                OutputError::InvalidIndex
            );
        }

        let mut hasher = Sha256::new();

        hasher.update(OUTPUT_ID_DOMAIN);
        hasher.update(network);
        hasher.update(checkpoint);
        hasher.update(transaction);
        hasher.update(index.to_be_bytes());
        hasher.update(self.digest());

        let id: Id =
            hasher.finalize().into();

        if id == [0; 32] {
            return Err(
                OutputError::InvalidOutputId
            );
        }

        Ok(id)
    }

    /// Candidate ownership record only.
    ///
    /// Does not validate the monetary commitment
    /// or prove that this output was signed.
    pub fn ownership_record(
        &self,
        network: Id,
        checkpoint: Id,
        transaction: Id,
        index: u32,
    ) -> Result<HybridOutput, OutputError> {

        Ok(HybridOutput {
            id: self.output_id(
                network,
                checkpoint,
                transaction,
                index,
            )?,
            owner: self.owner,
        })
    }
}

/// Derives ordered candidate ownership records.
///
/// No state is modified by this function.
pub fn derive_outputs(
    network: Id,
    checkpoint: Id,
    transaction: Id,
    outputs: &[CommittedOutput],
) -> Result<Vec<HybridOutput>, OutputError> {

    if outputs.is_empty()
        || outputs.len() > MAX_HYBRID_OUTPUTS
    {
        return Err(
            OutputError::InvalidCount
        );
    }

    let mut records =
        Vec::with_capacity(outputs.len());

    for (index, output) in
        outputs.iter().enumerate()
    {

        let record = output.ownership_record(
            network,
            checkpoint,
            transaction,
            index as u32,
        )?;

        if records.iter().any(
            |existing: &HybridOutput|
                existing.id == record.id
        ) {
            return Err(
                OutputError::InvalidOutputId
            );
        }

        records.push(record);
    }

    Ok(records)
}

#[cfg(test)]
mod tests {

    use super::*;

    fn output(
        owner: u8,
        commitment: u8,
    ) -> CommittedOutput {

        CommittedOutput::new(
            HybridOwner::from_identity(
                [owner; 32]
            ).unwrap(),
            [commitment; 32],
        ).unwrap()
    }

    fn id(
        value: &CommittedOutput,
        index: u32,
    ) -> Id {

        value.output_id(
            [90; 32],
            [91; 32],
            [92; 32],
            index,
        ).unwrap()
    }

    #[test]
    fn canonical_roundtrip() {

        let value = output(11, 22);

        assert_eq!(
            CommittedOutput::decode(
                &value.encode()
            ).unwrap(),
            value,
        );
    }

    #[test]
    fn canonical_length() {

        assert_eq!(
            output(11, 22).encode().len(),
            74,
        );
    }

    #[test]
    fn null_commitment_rejected() {

        assert_eq!(
            CommittedOutput::new(
                HybridOwner::from_identity(
                    [11; 32]
                ).unwrap(),
                [0; 32],
            ),
            Err(OutputError::InvalidCommitment),
        );
    }

    #[test]
    fn truncated_encoding_rejected() {

        let bytes = output(11, 22).encode();

        for length in 0..OUTPUT_ENCODED_SIZE {

            assert_eq!(
                CommittedOutput::decode(
                    &bytes[..length]
                ),
                Err(OutputError::InvalidLength),
            );
        }
    }

    #[test]
    fn trailing_bytes_rejected() {

        let mut bytes =
            output(11, 22).encode().to_vec();

        bytes.push(0);

        assert_eq!(
            CommittedOutput::decode(&bytes),
            Err(OutputError::InvalidLength),
        );
    }

    #[test]
    fn invalid_owner_rejected() {

        let mut bytes =
            output(11, 22).encode();

        bytes[0] ^= 1;

        assert_eq!(
            CommittedOutput::decode(&bytes),
            Err(OutputError::InvalidOwner),
        );
    }

    #[test]
    fn digest_is_deterministic() {

        assert_eq!(
            output(11, 22).digest(),
            output(11, 22).digest(),
        );
    }

    #[test]
    fn owner_changes_digest() {

        assert_ne!(
            output(11, 22).digest(),
            output(12, 22).digest(),
        );
    }

    #[test]
    fn commitment_changes_digest() {

        assert_ne!(
            output(11, 22).digest(),
            output(11, 23).digest(),
        );
    }

    #[test]
    fn valid_digest_accepted() {

        let value = output(11, 22);

        assert_eq!(
            value.verify_digest(value.digest()),
            Ok(()),
        );
    }

    #[test]
    fn owner_substitution_rejected() {

        let expected =
            output(11, 22).digest();

        assert_eq!(
            output(12, 22)
                .verify_digest(expected),
            Err(OutputError::CommitmentMismatch),
        );
    }

    #[test]
    fn commitment_substitution_rejected() {

        let expected =
            output(11, 22).digest();

        assert_eq!(
            output(11, 23)
                .verify_digest(expected),
            Err(OutputError::CommitmentMismatch),
        );
    }

    #[test]
    fn output_index_changes_id() {

        let value = output(11, 22);

        assert_ne!(
            id(&value, 0),
            id(&value, 1),
        );
    }

    #[test]
    fn owner_changes_output_id() {

        assert_ne!(
            id(&output(11, 22), 0),
            id(&output(12, 22), 0),
        );
    }

    #[test]
    fn commitment_changes_output_id() {

        assert_ne!(
            id(&output(11, 22), 0),
            id(&output(11, 23), 0),
        );
    }

    #[test]
    fn network_changes_output_id() {

        let value = output(11, 22);

        assert_ne!(
            id(&value, 0),
            value.output_id(
                [93; 32],
                [91; 32],
                [92; 32],
                0,
            ).unwrap(),
        );
    }

    #[test]
    fn checkpoint_changes_output_id() {

        let value = output(11, 22);

        assert_ne!(
            id(&value, 0),
            value.output_id(
                [90; 32],
                [94; 32],
                [92; 32],
                0,
            ).unwrap(),
        );
    }

    #[test]
    fn transaction_changes_output_id() {

        let value = output(11, 22);

        assert_ne!(
            id(&value, 0),
            value.output_id(
                [90; 32],
                [91; 32],
                [95; 32],
                0,
            ).unwrap(),
        );
    }

    #[test]
    fn null_network_rejected() {

        assert_eq!(
            output(11, 22).output_id(
                [0; 32],
                [91; 32],
                [92; 32],
                0,
            ),
            Err(OutputError::InvalidContext),
        );
    }

    #[test]
    fn null_checkpoint_rejected() {

        assert_eq!(
            output(11, 22).output_id(
                [90; 32],
                [0; 32],
                [92; 32],
                0,
            ),
            Err(OutputError::InvalidContext),
        );
    }

    #[test]
    fn null_transaction_rejected() {

        assert_eq!(
            output(11, 22).output_id(
                [90; 32],
                [91; 32],
                [0; 32],
                0,
            ),
            Err(OutputError::InvalidTransaction),
        );
    }

    #[test]
    fn excessive_index_rejected() {

        assert_eq!(
            output(11, 22).output_id(
                [90; 32],
                [91; 32],
                [92; 32],
                MAX_HYBRID_OUTPUTS as u32,
            ),
            Err(OutputError::InvalidIndex),
        );
    }

    #[test]
    fn ownership_record_preserved() {

        let value = output(11, 22);

        let record = value.ownership_record(
            [90; 32],
            [91; 32],
            [92; 32],
            0,
        ).unwrap();

        assert_eq!(
            record.owner,
            value.owner(),
        );

        assert_eq!(
            record.id,
            id(&value, 0),
        );
    }

    #[test]
    fn identical_outputs_distinguished() {

        let value = output(11, 22);

        let records = derive_outputs(
            [90; 32],
            [91; 32],
            [92; 32],
            &[value, value],
        ).unwrap();

        assert_eq!(records.len(), 2);

        assert_ne!(
            records[0].id,
            records[1].id,
        );
    }

    #[test]
    fn output_order_preserved() {

        let records = derive_outputs(
            [90; 32],
            [91; 32],
            [92; 32],
            &[
                output(11, 22),
                output(12, 23),
            ],
        ).unwrap();

        assert_eq!(
            records[0].owner.identity(),
            [11; 32],
        );

        assert_eq!(
            records[1].owner.identity(),
            [12; 32],
        );
    }

    #[test]
    fn empty_outputs_rejected() {

        assert_eq!(
            derive_outputs(
                [90; 32],
                [91; 32],
                [92; 32],
                &[],
            ),
            Err(OutputError::InvalidCount),
        );
    }

    #[test]
    fn excessive_outputs_rejected() {

        let outputs = vec![
            output(11, 22);
            MAX_HYBRID_OUTPUTS + 1
        ];

        assert_eq!(
            derive_outputs(
                [90; 32],
                [91; 32],
                [92; 32],
                &outputs,
            ),
            Err(OutputError::InvalidCount),
        );
    }

    #[test]
    fn maximum_outputs_accepted() {

        let outputs = vec![
            output(11, 22);
            MAX_HYBRID_OUTPUTS
        ];

        let records = derive_outputs(
            [90; 32],
            [91; 32],
            [92; 32],
            &outputs,
        ).unwrap();

        assert_eq!(
            records.len(),
            MAX_HYBRID_OUTPUTS,
        );
    }
}