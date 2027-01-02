use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
use merlin::Transcript;
use rand::rngs::OsRng;

// Single source of truth: money.rs (ChatGPT review of step 1E).
pub use money::{UNIT, MAX_SUPPLY};

const DOMAIN: &[u8] = b"NOVBIT-V3.1-RANGE-EXPERIMENTAL";
const BITS: usize = 64;

pub fn prove_amount(
    amount: u64
) -> Result<(Vec<u8>, [u8; 32]), String> {

    if amount > MAX_SUPPLY {
        return Err("Amount exceeds monetary limit".into());
    }

    let bp = BulletproofGens::new(BITS, 1);
    let pc = PedersenGens::default();
    let blind = Scalar::random(&mut OsRng);
    let mut transcript = Transcript::new(DOMAIN);

    let (proof, commitment) = RangeProof::prove_single(
        &bp,
        &pc,
        &mut transcript,
        amount,
        &blind,
        BITS,
    ).map_err(|e| format!("{:?}", e))?;

    Ok((proof.to_bytes(), commitment.to_bytes()))
}

pub fn verify_range(
    proof_bytes: &[u8],
    commitment: [u8; 32]
) -> bool {

    if proof_bytes.len() != 672 {
        return false;
    }

    let commitment = CompressedRistretto(commitment);

    if commitment.decompress().is_none() {
        return false;
    }

    let proof = match RangeProof::from_bytes(proof_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };

    let bp = BulletproofGens::new(BITS, 1);
    let pc = PedersenGens::default();
    let mut transcript = Transcript::new(DOMAIN);

    proof.verify_single(
        &bp,
        &pc,
        &mut transcript,
        &commitment,
        BITS,
    ).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn valid_amount() {
        let (p, c) = prove_amount(50 * UNIT).unwrap();
        assert!(verify_range(&p, c));
    }

    #[test]
    fn zero_amount() {
        let (p, c) = prove_amount(0).unwrap();
        assert!(verify_range(&p, c));
    }

    #[test]
    fn smallest_unit() {
        let (p, c) = prove_amount(1).unwrap();
        assert!(verify_range(&p, c));
    }

    #[test]
    fn maximum_amount() {
        let (p, c) = prove_amount(MAX_SUPPLY).unwrap();
        assert!(verify_range(&p, c));
    }

    #[test]
    fn excessive_amount() {
        assert!(prove_amount(MAX_SUPPLY + 1).is_err());
    }

    #[test]
    fn tampered_proof() {
        let (mut p, c) = prove_amount(UNIT).unwrap();
        p[0] ^= 1;
        assert!(!verify_range(&p, c));
    }

    #[test]
    fn wrong_commitment() {
        let (p, _) = prove_amount(UNIT).unwrap();
        let (_, c) = prove_amount(2 * UNIT).unwrap();
        assert!(!verify_range(&p, c));
    }

    #[test]
    fn empty_proof() {
        assert!(!verify_range(&[], [0u8; 32]));
    }

    #[test]
    fn oversized_proof() {
        assert!(!verify_range(&vec![0; 10000], [0u8; 32]));
    }

    #[test]
    fn invalid_commitment() {
        let (p, _) = prove_amount(UNIT).unwrap();
        assert!(!verify_range(&p, [255u8; 32]));
    }

    #[test]
    fn randomized_commitments() {
        let (_, c1) = prove_amount(UNIT).unwrap();
        let (_, c2) = prove_amount(UNIT).unwrap();
        assert_ne!(c1, c2);
    }

    #[test]
    fn performance() {
        let start = Instant::now();
        let (p, c) = prove_amount(50 * UNIT).unwrap();

        println!("Proof generation: {:?}", start.elapsed());
        println!("Proof size: {} bytes", p.len());

        let start = Instant::now();
        assert!(verify_range(&p, c));

        println!("Proof verification: {:?}", start.elapsed());
    }

    #[test]
    fn range_limit_is_not_supply_limit() {
        let bp = BulletproofGens::new(BITS, 1);
        let pc = PedersenGens::default();
        let blind = Scalar::random(&mut OsRng);
        let mut transcript = Transcript::new(DOMAIN);

        let (p, c) = RangeProof::prove_single(
            &bp, &pc, &mut transcript,
            MAX_SUPPLY + 1, &blind, BITS
        ).unwrap();

        // A 64-bit proof alone does not enforce MAX_SUPPLY.
        assert!(verify_range(&p.to_bytes(), c.to_bytes()));
    }
}

pub mod output_id;

/// Profil reellement compile dans le coeur ; le pont compare ces valeurs aux siennes a la compilation.
pub const PROFIL_TESTNET: bool = cfg!(feature = "testnet_prive");
pub const PROFIL_HYBRIDE01: bool = cfg!(feature = "hybride01");
pub const PROFIL_AGREG01: bool = cfg!(feature = "preuves_agregees");

#[cfg(feature = "testnet_prive")]
pub mod testnet_profile_domaine01;

#[cfg(feature = "preuves_agregees")]
pub mod agreg01;

#[cfg(feature = "hybride01")]
pub mod hybride01;
#[cfg(feature = "hybride01")]
pub mod portefeuille01;
#[cfg(feature = "hybride01")]
pub mod mises_a_niveau;
pub mod transaction_intent;

pub mod transaction;

pub mod ledger;

pub mod money;

pub mod crypto;

pub mod block;

pub mod consensus;

pub mod pow;

pub mod difficulty;

pub mod block_codec_r1c11a;

#[cfg(not(feature = "hybride01"))]
pub mod payment_opening_pp1;

pub mod crypto_lock_cl1;

#[cfg(not(feature = "hybride01"))]
pub mod quantum_authorization_r11;

#[cfg(not(feature = "hybride01"))]
pub mod hybrid_owner_r13;

#[cfg(not(feature = "hybride01"))]
pub mod hybrid_transaction_r14;

#[cfg(not(feature = "hybride01"))]
pub mod hybrid_ledger_r15;

#[cfg(not(feature = "hybride01"))]
pub mod hybrid_output_r16;

#[cfg(not(feature = "hybride01"))]
pub mod hybrid_signed_transaction_r17;

#[cfg(not(feature = "hybride01"))]
pub mod hybrid_money_r28;
