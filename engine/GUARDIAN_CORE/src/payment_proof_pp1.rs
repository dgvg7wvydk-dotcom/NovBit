use novbit_bulletproofs::block::Block;

use novbit_bulletproofs::consensus::ConsensusState;


#[cfg(test)]
use novbit_bulletproofs::crypto::verify_opening;

use novbit_bulletproofs::money::UNIT;

pub type Id = [u8; 32];

const MAGIC: &[u8; 8] = b"NOVBPP01";

pub const VERSION: u8 = 1;

pub const RECEIPT_SIZE: usize = 153;

pub const MAX_HISTORY: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentError {
    Format,
    Version,
    InvalidAmount,
    InvalidIdentity,
    WrongNetwork,
    WrongRecipient,
    WrongAmount,
    WrongOutput,
    WrongBlock,
    InvalidChain,
    InvalidOpening,
    InsufficientConfirmations,
    HistoryLimit,
    MissingPayment,
    Arithmetic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentReceipt {
    pub chain_id: Id,
    pub block_hash: Id,
    pub height: u64,
    pub output_id: Id,
    pub recipient: Id,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPayment {
    pub receipt: PaymentReceipt,
    pub confirmations: u64,
    pub currently_unspent: bool,
}

impl PaymentReceipt {

    pub fn validate(&self) -> Result<(), PaymentError> {

        if self.amount == 0 ||
            self.amount > 21_000_000 * UNIT
        {
            return Err(PaymentError::InvalidAmount);
        }

        if self.height == 0 ||
            self.chain_id == [0; 32] ||
            self.block_hash == [0; 32] ||
            self.output_id == [0; 32] ||
            self.recipient == [0; 32]
        {
            return Err(PaymentError::InvalidIdentity);
        }

        Ok(())
    }

    pub fn encode(
        &self
    ) -> Result<[u8; RECEIPT_SIZE], PaymentError> {

        self.validate()?;

        let mut bytes = [0u8; RECEIPT_SIZE];

        bytes[0..8].copy_from_slice(MAGIC);

        bytes[8] = VERSION;

        bytes[9..41].copy_from_slice(
            &self.chain_id
        );

        bytes[41..73].copy_from_slice(
            &self.block_hash
        );

        bytes[73..81].copy_from_slice(
            &self.height.to_le_bytes()
        );

        bytes[81..113].copy_from_slice(
            &self.output_id
        );

        bytes[113..145].copy_from_slice(
            &self.recipient
        );

        bytes[145..153].copy_from_slice(
            &self.amount.to_le_bytes()
        );

        Ok(bytes)
    }

    pub fn decode(
        bytes: &[u8]
    ) -> Result<Self, PaymentError> {

        if bytes.len() != RECEIPT_SIZE {
            return Err(PaymentError::Format);
        }

        if &bytes[0..8] != MAGIC {
            return Err(PaymentError::Format);
        }

        if bytes[8] != VERSION {
            return Err(PaymentError::Version);
        }

        let receipt = Self {

            chain_id:
                bytes[9..41].try_into().unwrap(),

            block_hash:
                bytes[41..73].try_into().unwrap(),

            height: u64::from_le_bytes(
                bytes[73..81].try_into().unwrap()
            ),

            output_id:
                bytes[81..113].try_into().unwrap(),

            recipient:
                bytes[113..145].try_into().unwrap(),

            amount: u64::from_le_bytes(
                bytes[145..153].try_into().unwrap()
            ),
        };

        receipt.validate()?;

        Ok(receipt)
    }
}

// This verifier checks an explicitly supplied chain.
// The caller must obtain the base and active tip
// from a trusted consensus source.

pub fn verify_payment(
    base: &ConsensusState,
    blocks: &[Block],
    now: u64,
    expected_tip: Id,
    receipt: &PaymentReceipt,
    expected_recipient: Id,
    expected_amount: u64,
    minimum_confirmations: u64,
    opening: &[u8; 32],
) -> Result<VerifiedPayment, PaymentError>

{
    receipt.validate()?;

    if receipt.chain_id != base.tip() {
        return Err(PaymentError::WrongNetwork);
    }

    if receipt.recipient != expected_recipient {
        return Err(PaymentError::WrongRecipient);
    }

    if receipt.amount != expected_amount {
        return Err(PaymentError::WrongAmount);
    }

    if minimum_confirmations == 0 {
        return Err(
            PaymentError::InsufficientConfirmations
        );
    }

    if blocks.len() > MAX_HISTORY {
        return Err(PaymentError::HistoryLimit);
    }

    let mut state = base.clone();

    let mut commitment = None;

    for block in blocks {

        state.apply_block(block, now)
            .map_err(|_| PaymentError::InvalidChain)?;

        if block.height != receipt.height {
            continue;
        }

        if block.hash != receipt.block_hash {
            return Err(PaymentError::WrongBlock);
        }

        for transaction in &block.transactions {

            for (id, output) in transaction.output_ids
                .iter()
                .zip(transaction.intent.outputs.iter())
            {
                if *id != receipt.output_id {
                    continue;
                }

                if output.owner != receipt.recipient {
                    return Err(
                        PaymentError::WrongRecipient
                    );
                }

                if commitment.is_some() {
                    return Err(
                        PaymentError::WrongOutput
                    );
                }

                commitment = Some(
                    output.commitment
                );
            }
        }
    }

    if state.tip() != expected_tip {
        return Err(PaymentError::InvalidChain);
    }

    let commitment = commitment.ok_or(
        PaymentError::MissingPayment
    )?;

    let confirmations = state.height()
        .checked_sub(receipt.height)
        .and_then(|v| v.checked_add(1))
        .ok_or(PaymentError::Arithmetic)?;

    if confirmations < minimum_confirmations {
        return Err(
            PaymentError::InsufficientConfirmations
        );
    }

    if !novbit_bulletproofs::payment_opening_pp1::verify_payment_opening(
        &commitment,
        receipt.amount,
        opening,
    ) {
        return Err(PaymentError::InvalidOpening);
    }

    Ok(VerifiedPayment {
        receipt: receipt.clone(),
        confirmations,
        currently_unspent:
            state.ledger().contains(
                &receipt.output_id
            ),
    })
}

#[cfg(test)]
mod tests {

    use super::*;

    use novbit_bulletproofs::crypto::{
        create_output,
        generate_key,
        public_key,
        random_blinding,
    };

    fn receipt() -> PaymentReceipt {

        PaymentReceipt {
            chain_id: [1; 32],
            block_hash: [2; 32],
            height: 194,
            output_id: [3; 32],
            recipient: [4; 32],
            amount: 30 * UNIT,
        }
    }

    #[test]
    fn pp01_receipt_roundtrip() {

        let original = receipt();

        let encoded = original.encode().unwrap();

        assert_eq!(
            PaymentReceipt::decode(&encoded).unwrap(),
            original,
        );
    }

    #[test]
    fn pp02_deterministic_encoding() {

        let value = receipt();

        assert_eq!(
            value.encode().unwrap(),
            value.encode().unwrap(),
        );
    }

    #[test]
    fn pp03_wrong_magic() {

        let mut bytes = receipt().encode().unwrap();

        bytes[0] ^= 1;

        assert_eq!(
            PaymentReceipt::decode(&bytes),
            Err(PaymentError::Format),
        );
    }

    #[test]
    fn pp04_wrong_version() {

        let mut bytes = receipt().encode().unwrap();

        bytes[8] = 2;

        assert_eq!(
            PaymentReceipt::decode(&bytes),
            Err(PaymentError::Version),
        );
    }

    #[test]
    fn pp05_all_truncated_prefixes() {

        let bytes = receipt().encode().unwrap();

        for length in 0..bytes.len() {

            assert!(
                PaymentReceipt::decode(
                    &bytes[..length]
                ).is_err()
            );
        }
    }

    #[test]
    fn pp06_trailing_data() {

        let mut bytes =
            receipt().encode().unwrap().to_vec();

        bytes.push(0);

        assert!(
            PaymentReceipt::decode(&bytes).is_err()
        );
    }

    #[test]
    fn pp07_zero_amount() {

        let mut value = receipt();

        value.amount = 0;

        assert_eq!(
            value.encode(),
            Err(PaymentError::InvalidAmount),
        );
    }

    #[test]
    fn pp08_excessive_amount() {

        let mut value = receipt();

        value.amount = 21_000_000 * UNIT + 1;

        assert_eq!(
            value.encode(),
            Err(PaymentError::InvalidAmount),
        );
    }

    #[test]
    fn pp09_zero_chain_identity() {

        let mut value = receipt();

        value.chain_id = [0; 32];

        assert_eq!(
            value.encode(),
            Err(PaymentError::InvalidIdentity),
        );
    }

    #[test]
    fn pp10_zero_output_identity() {

        let mut value = receipt();

        value.output_id = [0; 32];

        assert!(
            value.encode().is_err()
        );
    }

    #[test]
    fn pp11_zero_recipient() {

        let mut value = receipt();

        value.recipient = [0; 32];

        assert!(
            value.encode().is_err()
        );
    }

    #[test]
    fn pp12_zero_height() {

        let mut value = receipt();

        value.height = 0;

        assert!(
            value.encode().is_err()
        );
    }

    #[test]
    fn pp13_valid_amount_opening() {

        let key = generate_key();

        let blind = random_blinding();

        let output = create_output(
            public_key(&key),
            30 * UNIT,
            &blind,
        ).unwrap();

        assert!(
            verify_opening(
                &output.commitment,
                30 * UNIT,
                &blind,
            )
        );
    }

    #[test]
    fn pp14_forged_amount_rejected() {

        let key = generate_key();

        let blind = random_blinding();

        let output = create_output(
            public_key(&key),
            30 * UNIT,
            &blind,
        ).unwrap();

        assert!(
            !verify_opening(
                &output.commitment,
                31 * UNIT,
                &blind,
            )
        );
    }

    #[test]
    fn pp15_wrong_opening_rejected() {

        let key = generate_key();

        let blind = random_blinding();

        let other = random_blinding();

        let output = create_output(
            public_key(&key),
            30 * UNIT,
            &blind,
        ).unwrap();

        assert!(
            !verify_opening(
                &output.commitment,
                30 * UNIT,
                &other,
            )
        );
    }

    #[test]
    fn pp16_missing_payment_rejected() {

        let base =
            ConsensusState::experimental_reference(
                [1; 32],
                100_000,
            ).unwrap();

        let value = receipt();

        assert_eq!(
            verify_payment(
                &base,
                &[],
                1_000_000,
                base.tip(),
                &value,
                value.recipient,
                value.amount,
                1,
                &[0; 32],
            ),
            Err(PaymentError::MissingPayment),
        );
    }
}