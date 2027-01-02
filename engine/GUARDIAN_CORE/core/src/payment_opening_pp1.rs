use curve25519_dalek::scalar::Scalar;

pub fn verify_payment_opening(
    commitment: &[u8; 32],
    amount: u64,
    opening: &[u8; 32],
) -> bool {

    let scalar = match Option::<Scalar>::from(
        Scalar::from_canonical_bytes(*opening)
    ) {
        Some(value) => value,
        None => return false,
    };

    crate::crypto::verify_opening(
        commitment,
        amount,
        &scalar,
    )
}