#![forbid(unsafe_code)]

use crate::payment_proof_pp1::VerifiedPayment;

use novbit_quantum_privacy_experiment::
    secure_payment_registry_pp2_r3b::{
        SecurePaymentRegistry,
        SecureRegistryError,
        RegistryAnchor,
    };

pub fn record_verified_payment(
    registry: &mut SecurePaymentRegistry,
    payment: &VerifiedPayment,
) -> Result<
    RegistryAnchor,
    SecureRegistryError,
> {

    if payment.receipt.chain_id != registry.network()
        || payment.confirmations == 0
    {
        return Err(
            SecureRegistryError::WrongContext
        );
    }

    registry.record(
        payment.receipt.output_id,
        payment.receipt.recipient,
    )
}