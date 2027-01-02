
use bulletproofs::PedersenGens;
#[cfg(not(feature = "preuves_agregees"))]
use bulletproofs::{
    BulletproofGens,
    RangeProof,
};

use curve25519_dalek::ristretto::CompressedRistretto;
/// Type public des masques, pour les appelants qui ne dependent pas de curve25519-dalek.
pub use curve25519_dalek::scalar::Scalar;

use ed25519_dalek::{
    Signature,
    SigningKey,
    VerifyingKey,
    Signer,
};

#[cfg(not(feature = "preuves_agregees"))]
use merlin::Transcript;

use rand::rngs::OsRng;

use sha2::{
    Digest,
    Sha256,
};

use crate::money::MAX_SUPPLY;

use crate::transaction_intent::{
    Id,
    IntentOutput,
};

const MESSAGE_DOMAIN: &[u8] =
    b"NOVBIT-CORE-MESSAGE-V1";

#[cfg(not(feature = "preuves_agregees"))]
const LOWER_DOMAIN: &[u8] =
    b"NOVBIT-LOWER-V1";

#[cfg(not(feature = "preuves_agregees"))]
const UPPER_DOMAIN: &[u8] =
    b"NOVBIT-UPPER-V1";

pub const RANGE_BITS: usize = 64;

pub const MAX_MESSAGE_SIZE: usize =
    1_048_576;

pub fn sha256(data: &[u8]) -> Id {

    Sha256::digest(data).into()
}

pub fn generate_key() -> SigningKey {

    SigningKey::generate(&mut OsRng)
}

pub fn public_key(
    key: &SigningKey
) -> Id {

    key.verifying_key().to_bytes()
}

pub fn valid_public_key(
    owner: &Id
) -> bool {

    match VerifyingKey::from_bytes(owner) {

        Ok(key) => !key.is_weak(),

        Err(_) => false,
    }
}

pub fn random_blinding() -> Scalar {

    loop {

        let blind =
            Scalar::random(&mut OsRng);

        if blind != Scalar::ZERO {

            return blind;
        }
    }
}

fn message_payload(
    context: &[u8],
    message: &[u8]
) -> Result<Vec<u8>, &'static str> {

    if context.is_empty() || context.len() > 64 {

        return Err("invalid signing context");
    }

    if message.len() > MAX_MESSAGE_SIZE {

        return Err("message too large");
    }

    let mut payload = Vec::new();

    payload.extend_from_slice(
        MESSAGE_DOMAIN
    );

    payload.extend_from_slice(
        &(context.len() as u64).to_le_bytes()
    );

    payload.extend_from_slice(context);

    payload.extend_from_slice(
        &(message.len() as u64).to_le_bytes()
    );

    payload.extend_from_slice(message);

    Ok(payload)
}

pub fn sign_message(
    key: &SigningKey,
    context: &[u8],
    message: &[u8]
) -> Result<[u8; 64], &'static str> {

    let payload =
        message_payload(context, message)?;

    Ok(
        key.sign(&payload).to_bytes()
    )
}

pub fn verify_message(
    owner: &Id,
    context: &[u8],
    message: &[u8],
    signature: &[u8; 64]
) -> bool {

    let payload = match message_payload(
        context,
        message
    ) {

        Ok(value) => value,

        Err(_) => return false,
    };

    let key = match VerifyingKey::from_bytes(
        owner
    ) {

        Ok(value) => value,

        Err(_) => return false,
    };

    if key.is_weak() {

        return false;
    }

    let sig =
        Signature::from_bytes(signature);

    key.verify_strict(
        &payload,
        &sig
    ).is_ok()
}

pub fn commitment(
    amount: u64,
    blind: &Scalar
) -> Result<Id, &'static str> {

    if amount > MAX_SUPPLY {

        return Err("amount exceeds monetary cap");
    }

    Ok(
        PedersenGens::default()
            .commit(
                Scalar::from(amount),
                *blind
            )
            .compress()
            .to_bytes()
    )
}

pub fn verify_opening(
    claimed: &Id,
    amount: u64,
    blind: &Scalar
) -> bool {

    match commitment(amount, blind) {

        Ok(expected) => expected == *claimed,

        Err(_) => false,
    }
}

pub fn valid_commitment(
    claimed: &Id
) -> bool {

    CompressedRistretto(*claimed)
        .decompress()
        .is_some()
}

#[cfg(not(feature = "hybride01"))]
pub fn create_output(
    owner: Id,
    amount: u64,
    blind: &Scalar
) -> Result<IntentOutput, &'static str> {

    if !valid_public_key(&owner) {

        return Err("invalid output owner");
    }

    if amount > MAX_SUPPLY {

        return Err("amount exceeds monetary cap");
    }

    if *blind == Scalar::ZERO {

        return Err("zero blinding forbidden");
    }

    // AGREG01 etape 2b : la sortie ne porte que proprietaire et engagement ; voir `prove_range`.
    #[cfg(feature = "preuves_agregees")]
    {
        Ok(IntentOutput {
            owner, commitment: commitment(amount, blind)?,
            lower_proof: Vec::new(), upper_proof: Vec::new(),
        })
    }

    #[cfg(not(feature = "preuves_agregees"))]
    {
    let bp =
        BulletproofGens::new(RANGE_BITS, 1);

    let pc = PedersenGens::default();

    let mut lower_transcript =
        Transcript::new(LOWER_DOMAIN);

    let (lower, point) =
        RangeProof::prove_single(
            &bp,
            &pc,
            &mut lower_transcript,
            amount,
            blind,
            RANGE_BITS
        ).map_err(
            |_| "lower proof creation failed"
        )?;

    let mut upper_transcript =
        Transcript::new(UPPER_DOMAIN);

    let upper_blind = -*blind;

    let (upper, _) =
        RangeProof::prove_single(
            &bp,
            &pc,
            &mut upper_transcript,
            MAX_SUPPLY - amount,
            &upper_blind,
            RANGE_BITS
        ).map_err(
            |_| "upper proof creation failed"
        )?;

    Ok(
        IntentOutput {
            owner,
            commitment: point.to_bytes(),
            lower_proof: lower.to_bytes(),
            upper_proof: upper.to_bytes(),
        }
    )
    }
}

#[cfg(not(feature = "hybride01"))]
/// Cote portefeuille : contenu du champ `range_proof` pour les ouvertures (montant, masque)
/// de TOUTES les sorties, dans leur ordre. Vide hors AGREG01 (preuves dans chaque sortie).
pub fn prove_range(
    openings: &[(u64, &Scalar)]
) -> Result<Vec<u8>, &'static str> {

    #[cfg(not(feature = "preuves_agregees"))]
    {
        let _ = openings;
        Ok(Vec::new())
    }

    #[cfg(feature = "preuves_agregees")]
    {
        let amounts: Vec<u64> = openings.iter().map(|(a, _)| *a).collect();
        let blinds: Vec<Scalar> = openings.iter().map(|(_, b)| **b).collect();
        Ok(crate::agreg01::prove(&amounts, &blinds, crate::transaction_intent::NETWORK)?.0)
    }
}

/// Hors AGREG01 seulement : en mode agrege, une sortie seule n'est pas verifiable.
#[cfg(not(any(feature = "preuves_agregees", feature = "hybride01")))]
pub fn verify_output(
    output: &IntentOutput
) -> Result<(), &'static str> {

    crate::transaction::verify_output_proofs(
        output
    )
}

#[cfg(all(test, not(feature = "hybride01")))]
mod tests {

    use super::*;

    use crate::money::UNIT;

    // Port AGREG01 2b : verification d'une liste d'UNE sortie, meme chemin que le consensus.
    fn check(output: &IntentOutput, proof: &[u8]) -> Result<(), &'static str> {
        crate::transaction::verify_outputs(std::slice::from_ref(output), proof)
    }

    const CONTEXT: &[u8] =
        b"NOVBIT-WALLET-TEST";

    fn sample_output() -> (
        IntentOutput,
        SigningKey,
        Scalar
    ) {

        let key = generate_key();

        let blind = random_blinding();

        let output = create_output(
            public_key(&key),
            30 * UNIT,
            &blind
        ).unwrap();

        (output, key, blind)
    }

    #[test]
    fn crypto_sha256_known_vector() {

        let expected = [
            0xba, 0x78, 0x16, 0xbf,
            0x8f, 0x01, 0xcf, 0xea,
            0x41, 0x41, 0x40, 0xde,
            0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3,
            0x96, 0x17, 0x7a, 0x9c,
            0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];

        assert_eq!(
            sha256(b"abc"),
            expected
        );
    }

    #[test]
    fn crypto_hash_deterministic() {

        assert_eq!(
            sha256(b"NOVBIT"),
            sha256(b"NOVBIT")
        );
    }

    #[test]
    fn crypto_hash_modified_data() {

        assert_ne!(
            sha256(b"NOVBIT"),
            sha256(b"NOVBIT1")
        );
    }

    #[test]
    fn crypto_generated_key_valid() {

        let key = generate_key();

        assert!(
            valid_public_key(
                &public_key(&key)
            )
        );
    }

    #[test]
    fn crypto_independent_keys() {

        let a = generate_key();

        let b = generate_key();

        assert_ne!(
            public_key(&a),
            public_key(&b)
        );
    }

    #[test]
    fn crypto_weak_key_rejected() {

        assert!(
            !valid_public_key(&[0; 32])
        );
    }

    #[test]
    fn crypto_valid_signature() {

        let key = generate_key();

        let sig = sign_message(
            &key,
            CONTEXT,
            b"NOVBIT"
        ).unwrap();

        assert!(
            verify_message(
                &public_key(&key),
                CONTEXT,
                b"NOVBIT",
                &sig
            )
        );
    }

    #[test]
    fn crypto_modified_message_rejected() {

        let key = generate_key();

        let sig = sign_message(
            &key,
            CONTEXT,
            b"original"
        ).unwrap();

        assert!(
            !verify_message(
                &public_key(&key),
                CONTEXT,
                b"modified",
                &sig
            )
        );
    }

    #[test]
    fn crypto_wrong_owner_rejected() {

        let a = generate_key();

        let b = generate_key();

        let sig = sign_message(
            &a,
            CONTEXT,
            b"NOVBIT"
        ).unwrap();

        assert!(
            !verify_message(
                &public_key(&b),
                CONTEXT,
                b"NOVBIT",
                &sig
            )
        );
    }

    #[test]
    fn crypto_modified_signature_rejected() {

        let key = generate_key();

        let mut sig = sign_message(
            &key,
            CONTEXT,
            b"NOVBIT"
        ).unwrap();

        sig[10] ^= 1;

        assert!(
            !verify_message(
                &public_key(&key),
                CONTEXT,
                b"NOVBIT",
                &sig
            )
        );
    }

    #[test]
    fn crypto_wrong_context_rejected() {

        let key = generate_key();

        let sig = sign_message(
            &key,
            CONTEXT,
            b"NOVBIT"
        ).unwrap();

        assert!(
            !verify_message(
                &public_key(&key),
                b"OTHER-CONTEXT",
                b"NOVBIT",
                &sig
            )
        );
    }

    #[test]
    fn crypto_empty_context_rejected() {

        let key = generate_key();

        assert!(
            sign_message(
                &key,
                b"",
                b"NOVBIT"
            ).is_err()
        );
    }

    #[test]
    fn crypto_large_context_rejected() {

        let key = generate_key();

        assert!(
            sign_message(
                &key,
                &[1; 65],
                b"NOVBIT"
            ).is_err()
        );
    }

    #[test]
    fn crypto_large_message_rejected() {

        let key = generate_key();

        let data =
            vec![0; MAX_MESSAGE_SIZE + 1];

        assert!(
            sign_message(
                &key,
                CONTEXT,
                &data
            ).is_err()
        );
    }

    #[test]
    fn crypto_random_blinding_nonzero() {

        for _ in 0..100 {

            assert_ne!(
                random_blinding(),
                Scalar::ZERO
            );
        }
    }

    #[test]
    fn crypto_independent_blindings() {

        assert_ne!(
            random_blinding(),
            random_blinding()
        );
    }

    #[test]
    fn crypto_valid_commitment() {

        let blind = random_blinding();

        let point = commitment(
            50 * UNIT,
            &blind
        ).unwrap();

        assert!(valid_commitment(&point));
    }

    #[test]
    fn crypto_invalid_commitment() {

        assert!(
            !valid_commitment(&[255; 32])
        );
    }

    #[test]
    fn crypto_commitment_deterministic() {

        let blind = random_blinding();

        assert_eq!(
            commitment(UNIT, &blind),
            commitment(UNIT, &blind)
        );
    }

    #[test]
    fn crypto_same_amount_different_commitments() {

        let a = random_blinding();

        let b = random_blinding();

        assert_ne!(
            commitment(UNIT, &a),
            commitment(UNIT, &b)
        );
    }

    #[test]
    fn crypto_correct_opening() {

        let blind = random_blinding();

        let point =
            commitment(UNIT, &blind).unwrap();

        assert!(
            verify_opening(
                &point,
                UNIT,
                &blind
            )
        );
    }

    #[test]
    fn crypto_wrong_amount_rejected() {

        let blind = random_blinding();

        let point =
            commitment(UNIT, &blind).unwrap();

        assert!(
            !verify_opening(
                &point,
                UNIT + 1,
                &blind
            )
        );
    }

    #[test]
    fn crypto_wrong_blinding_rejected() {

        let a = random_blinding();

        let b = random_blinding();

        let point =
            commitment(UNIT, &a).unwrap();

        assert!(
            !verify_opening(
                &point,
                UNIT,
                &b
            )
        );
    }

    #[test]
    fn crypto_excessive_amount_rejected() {

        assert!(
            commitment(
                MAX_SUPPLY + 1,
                &random_blinding()
            ).is_err()
        );
    }

    #[test]
    fn crypto_valid_bounded_output() {

        let (output, _, blind) =
            sample_output();

        let proof = prove_range(&[(30 * UNIT, &blind)]).unwrap();


        assert!(
            check(&output, &proof).is_ok()
        );
    }

    #[test]
    fn crypto_output_opening_valid() {

        let (output, _, blind) =
            sample_output();

        assert!(
            verify_opening(
                &output.commitment,
                30 * UNIT,
                &blind
            )
        );
    }

    #[test]
    fn crypto_output_owner_preserved() {

        let (output, key, _) =
            sample_output();

        assert_eq!(
            output.owner,
            public_key(&key)
        );
    }

    #[test]
    fn crypto_output_proof_sizes() {

        let (output, _, _) =
            sample_output();

        // Port AGREG01 : 672/672 par defaut (inchange) ; 2b : 0/0, la preuve est hors de la sortie.
        assert_eq!(
            output.lower_proof.len(),
            crate::transaction_intent::LOWER_PROOF_LEN
        );

        assert_eq!(
            output.upper_proof.len(),
            crate::transaction_intent::UPPER_PROOF_LEN
        );
        #[cfg(not(feature = "preuves_agregees"))]
        assert_eq!(output.lower_proof.len(), 672);
        #[cfg(feature = "preuves_agregees")]
        assert_eq!(prove_range(&[(UNIT, &random_blinding())]).unwrap().len(), 736);
    }

    #[test]
    fn crypto_zero_amount_output() {

        let key = generate_key();

        let blind = random_blinding();

        let output = create_output(
            public_key(&key),
            0,
            &blind
        ).unwrap();

        assert!(
            check(
                &output,
                &prove_range(&[(0, &blind)]).unwrap()
            ).is_ok()
        );
    }

    #[test]
    fn crypto_maximum_amount_output() {

        let key = generate_key();

        let blind = random_blinding();

        let output = create_output(
            public_key(&key),
            MAX_SUPPLY,
            &blind
        ).unwrap();

        assert!(
            check(
                &output,
                &prove_range(&[(MAX_SUPPLY, &blind)]).unwrap()
            ).is_ok()
        );
    }

    #[test]
    fn crypto_output_over_cap_rejected() {

        let key = generate_key();

        assert!(
            create_output(
                public_key(&key),
                MAX_SUPPLY + 1,
                &random_blinding()
            ).is_err()
        );
    }

    #[test]
    fn crypto_output_zero_blind_rejected() {

        let key = generate_key();

        assert!(
            create_output(
                public_key(&key),
                UNIT,
                &Scalar::ZERO
            ).is_err()
        );
    }

    #[test]
    fn crypto_output_invalid_owner_rejected() {

        assert!(
            create_output(
                [0; 32],
                UNIT,
                &random_blinding()
            ).is_err()
        );
    }

    #[test]
    fn crypto_modified_lower_proof_rejected() {

        let (mut output, _, blind) =
            sample_output();

        #[allow(unused_mut)]
        let mut proof = prove_range(&[(30 * UNIT, &blind)]).unwrap();


        #[cfg(not(feature = "preuves_agregees"))]
        { output.lower_proof[100] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { proof[100] ^= 1; }

        assert!(
            check(&output, &proof).is_err()
        );
    }

    #[test]
    fn crypto_modified_upper_proof_rejected() {

        let (mut output, _, blind) =
            sample_output();

        #[allow(unused_mut)]
        let mut proof = prove_range(&[(30 * UNIT, &blind)]).unwrap();


        // Port AGREG01 : par defaut on altere la preuve haute ; en mode agrege le champ
        // haut doit rester vide, toute donnee ajoutee y est refusee.
        #[cfg(not(feature = "preuves_agregees"))]
        { output.upper_proof[100] ^= 1; }
        #[cfg(feature = "preuves_agregees")]
        { output.upper_proof.push(0); }

        assert!(
            check(&output, &proof).is_err()
        );
    }

    #[test]
    fn crypto_replaced_commitment_rejected() {

        let (mut output, _, blind) =
            sample_output();

        let proof = prove_range(&[(30 * UNIT, &blind)]).unwrap();


        output.commitment = commitment(
            31 * UNIT,
            &random_blinding()
        ).unwrap();

        assert!(
            check(&output, &proof).is_err()
        );
    }

    #[test]
    fn crypto_truncated_proof_rejected() {

        let (mut output, _, blind) =
            sample_output();

        #[allow(unused_mut)]
        let mut proof = prove_range(&[(30 * UNIT, &blind)]).unwrap();


        #[cfg(not(feature = "preuves_agregees"))]
        { output.lower_proof.pop(); }
        #[cfg(feature = "preuves_agregees")]
        { proof.pop(); }

        assert!(
            check(&output, &proof).is_err()
        );
    }

    #[test]
    fn crypto_weak_output_owner_rejected() {

        let (mut output, _, blind) =
            sample_output();

        let proof = prove_range(&[(30 * UNIT, &blind)]).unwrap();


        output.owner = [0; 32];

        assert!(
            check(&output, &proof).is_err()
        );
    }

    #[test]
    fn crypto_homomorphic_conservation() {

        let a = random_blinding();

        let b = random_blinding();

        let pc = PedersenGens::default();

        let input = pc.commit(
            Scalar::from(100 * UNIT),
            a
        );

        let recipient = pc.commit(
            Scalar::from(30 * UNIT),
            b
        );

        let change = pc.commit(
            Scalar::from(69 * UNIT),
            a - b
        );

        let fee = pc.commit(
            Scalar::from(UNIT),
            Scalar::ZERO
        );

        assert_eq!(
            input,
            recipient + change + fee
        );
    }

    #[test]
    fn crypto_performance_report() {

        let key = generate_key();

        let blind = random_blinding();

        let start = std::time::Instant::now();

        let output = create_output(
            public_key(&key),
            30 * UNIT,
            &blind
        ).unwrap();

        let proof = prove_range(&[(30 * UNIT, &blind)]).unwrap();

        println!(
            "Bounded proof creation: {:?}",
            start.elapsed()
        );

        let start = std::time::Instant::now();

        check(&output, &proof).unwrap();

        println!(
            "Bounded proof verification: {:?}",
            start.elapsed()
        );

        println!(
            "Commitment size: {} bytes",
            output.commitment.len()
        );

        println!(
            "Total proof size: {} bytes",
            output.lower_proof.len()
                + output.upper_proof.len()
                + proof.len()
        );

        println!("Cryptographic validation: OK");

        assert!(
            verify_opening(
                &output.commitment,
                30 * UNIT,
                &blind
            )
        );
    }
}

