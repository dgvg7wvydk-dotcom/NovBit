use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek::{
    ristretto::CompressedRistretto,
    scalar::Scalar,
};
use merlin::Transcript;
use rand::rngs::OsRng;

const UNIT: u64 = 100_000_000;
const MAX: u64 = 21_000_000 * UNIT;
const BITS: usize = 64;

struct BoundedProof {
    lower: Vec<u8>,
    upper: Vec<u8>,
    commitment: [u8; 32],
}

fn prove(amount: u64) -> Result<BoundedProof, String> {
    if amount > MAX {
        return Err("Amount exceeds maximum".into());
    }

    let bp = BulletproofGens::new(BITS, 1);
    let pc = PedersenGens::default();
    let blind = Scalar::random(&mut OsRng);

    let (lower, commitment) = RangeProof::prove_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-LOWER-V1"),
        amount, &blind, BITS,
    ).map_err(|e| format!("{:?}", e))?;

    let (upper, _) = RangeProof::prove_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-UPPER-V1"),
        MAX - amount, &(-blind), BITS,
    ).map_err(|e| format!("{:?}", e))?;

    Ok(BoundedProof {
        lower: lower.to_bytes(),
        upper: upper.to_bytes(),
        commitment: commitment.to_bytes(),
    })
}

fn verify(p: &BoundedProof) -> bool {
    if p.lower.len() != 672 || p.upper.len() != 672 {
        return false;
    }

    let commitment = CompressedRistretto(p.commitment);

    let point = match commitment.decompress() {
        Some(v) => v,
        None => return false,
    };

    let lower = match RangeProof::from_bytes(&p.lower) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let upper = match RangeProof::from_bytes(&p.upper) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let bp = BulletproofGens::new(BITS, 1);
    let pc = PedersenGens::default();

    let complement = (
        pc.commit(Scalar::from(MAX), Scalar::ZERO) - point
    ).compress();

    lower.verify_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-LOWER-V1"),
        &commitment, BITS,
    ).is_ok()
    &&
    upper.verify_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-UPPER-V1"),
        &complement, BITS,
    ).is_ok()
}

#[test]
fn valid_amount() {
    assert!(verify(&prove(50 * UNIT).unwrap()));
}

#[test]
fn zero_amount() {
    assert!(verify(&prove(0).unwrap()));
}

#[test]
fn smallest_unit() {
    assert!(verify(&prove(1).unwrap()));
}

#[test]
fn maximum_amount() {
    assert!(verify(&prove(MAX).unwrap()));
}

#[test]
fn excessive_amount() {
    assert!(prove(MAX + 1).is_err());
}

#[test]
fn tampered_lower() {
    let mut p = prove(UNIT).unwrap();
    p.lower[0] ^= 1;
    assert!(!verify(&p));
}

#[test]
fn tampered_upper() {
    let mut p = prove(UNIT).unwrap();
    p.upper[0] ^= 1;
    assert!(!verify(&p));
}

#[test]
fn missing_upper() {
    let mut p = prove(UNIT).unwrap();
    p.upper.clear();
    assert!(!verify(&p));
}

#[test]
fn mixed_proofs() {
    let mut p = prove(UNIT).unwrap();
    p.upper = prove(2 * UNIT).unwrap().upper;
    assert!(!verify(&p));
}

#[test]
fn wrong_commitment() {
    let mut p = prove(UNIT).unwrap();
    p.commitment = prove(2 * UNIT).unwrap().commitment;
    assert!(!verify(&p));
}

#[test]
fn malicious_over_limit() {
    let bp = BulletproofGens::new(BITS, 1);
    let pc = PedersenGens::default();
    let blind = Scalar::random(&mut OsRng);

    let (lower, commitment) = RangeProof::prove_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-LOWER-V1"),
        MAX + 1, &blind, BITS,
    ).unwrap();

    let (upper, _) = RangeProof::prove_single(
        &bp, &pc,
        &mut Transcript::new(b"NOVBIT-UPPER-V1"),
        0, &(-blind), BITS,
    ).unwrap();

    let forged = BoundedProof {
        lower: lower.to_bytes(),
        upper: upper.to_bytes(),
        commitment: commitment.to_bytes(),
    };

    assert!(!verify(&forged));
}

#[test]
fn performance() {
    let start = std::time::Instant::now();
    let p = prove(50 * UNIT).unwrap();

    println!("Generation: {:?}", start.elapsed());
    println!("Proof bytes: {}", p.lower.len() + p.upper.len());

    let start = std::time::Instant::now();
    assert!(verify(&p));
    println!("Verification: {:?}", start.elapsed());
}
