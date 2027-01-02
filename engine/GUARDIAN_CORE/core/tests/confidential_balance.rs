use bulletproofs::PedersenGens;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use rand::rngs::OsRng;

const UNIT: u64 = 100_000_000;
const MAX: u64 = 21_000_000 * UNIT;
const MAX_ITEMS: usize = 64;

type Commitment = [u8; 32];

fn commit(amount: u64, blind: Scalar) -> Commitment {
    PedersenGens::default()
        .commit(Scalar::from(amount), blind)
        .compress()
        .to_bytes()
}

fn verify_balance(
    inputs: &[Commitment],
    outputs: &[Commitment],
    fee: u64,
) -> bool {

    if inputs.is_empty() || outputs.is_empty() {
        return false;
    }

    if inputs.len() > MAX_ITEMS ||
       outputs.len() > MAX_ITEMS ||
       fee > MAX {
        return false;
    }

    let mut total = RistrettoPoint::identity();

    for bytes in inputs {
        match CompressedRistretto(*bytes).decompress() {
            Some(point) => total += point,
            None => return false,
        }
    }

    for bytes in outputs {
        match CompressedRistretto(*bytes).decompress() {
            Some(point) => total -= point,
            None => return false,
        }
    }

    let fee_point = PedersenGens::default()
        .commit(Scalar::from(fee), Scalar::ZERO);

    total -= fee_point;

    total == RistrettoPoint::identity()
}

fn example() -> (Vec<Commitment>, Vec<Commitment>, u64) {
    let a = Scalar::random(&mut OsRng);
    let b = Scalar::random(&mut OsRng);

    (
        vec![commit(100 * UNIT, a)],
        vec![
            commit(30 * UNIT, b),
            commit(69 * UNIT, a - b),
        ],
        UNIT,
    )
}

#[test]
fn valid_transaction() {
    let (i, o, f) = example();
    assert!(verify_balance(&i, &o, f));
}

#[test]
fn fraudulent_inflation() {
    let a = Scalar::random(&mut OsRng);
    let b = Scalar::random(&mut OsRng);

    let i = [commit(100 * UNIT, a)];

    let o = [
        commit(30 * UNIT, b),
        commit(79 * UNIT, a - b),
    ];

    assert!(!verify_balance(&i, &o, UNIT));
}

#[test]
fn missing_amount() {
    let a = Scalar::random(&mut OsRng);
    let i = [commit(100 * UNIT, a)];
    let o = [commit(98 * UNIT, a)];

    assert!(!verify_balance(&i, &o, UNIT));
}

#[test]
fn incorrect_fee() {
    let (i, o, _) = example();
    assert!(!verify_balance(&i, &o, 2 * UNIT));
}

#[test]
fn zero_fee() {
    let a = Scalar::random(&mut OsRng);
    let i = [commit(100 * UNIT, a)];
    let o = [commit(100 * UNIT, a)];

    assert!(verify_balance(&i, &o, 0));
}

#[test]
fn multiple_inputs() {
    let a = Scalar::random(&mut OsRng);
    let b = Scalar::random(&mut OsRng);
    let c = Scalar::random(&mut OsRng);

    let i = [
        commit(40 * UNIT, a),
        commit(60 * UNIT, b),
    ];

    let o = [
        commit(30 * UNIT, c),
        commit(69 * UNIT, a + b - c),
    ];

    assert!(verify_balance(&i, &o, UNIT));
}

#[test]
fn invalid_input_point() {
    let (_, o, f) = example();
    assert!(!verify_balance(&[[255u8; 32]], &o, f));
}

#[test]
fn invalid_output_point() {
    let (i, _, f) = example();
    assert!(!verify_balance(&i, &[[255u8; 32]], f));
}

#[test]
fn empty_inputs() {
    let (_, o, f) = example();
    assert!(!verify_balance(&[], &o, f));
}

#[test]
fn empty_outputs() {
    let (i, _, f) = example();
    assert!(!verify_balance(&i, &[], f));
}

#[test]
fn excessive_fee() {
    let (i, o, _) = example();
    assert!(!verify_balance(&i, &o, MAX + 1));
}

#[test]
fn excessive_inputs() {
    let (i, o, f) = example();
    let many = vec![i[0]; MAX_ITEMS + 1];

    assert!(!verify_balance(&many, &o, f));
}

#[test]
fn excessive_outputs() {
    let (i, o, f) = example();
    let many = vec![o[0]; MAX_ITEMS + 1];

    assert!(!verify_balance(&i, &many, f));
}

#[test]
fn incorrect_blinding_balance() {
    let a = Scalar::random(&mut OsRng);
    let i = [commit(100 * UNIT, a)];
    let o = [commit(99 * UNIT, a + Scalar::ONE)];

    assert!(!verify_balance(&i, &o, UNIT));
}

#[test]
fn smallest_unit() {
    let a = Scalar::random(&mut OsRng);
    let i = [commit(2, a)];
    let o = [commit(1, a)];

    assert!(verify_balance(&i, &o, 1));
}

#[test]
fn balance_alone_does_not_prevent_replay() {
    let (i, o, f) = example();

    assert!(verify_balance(&i, &o, f));
    assert!(verify_balance(&i, &o, f));
}

#[test]
fn balance_alone_does_not_prove_range() {
    let a = Scalar::random(&mut OsRng);

    let i = [commit(MAX + 1, a)];
    let o = [commit(MAX + 1, a)];

    assert!(verify_balance(&i, &o, 0));
}

#[test]
fn performance() {
    let (i, o, f) = example();
    let start = std::time::Instant::now();

    assert!(verify_balance(&i, &o, f));

    println!("Balance verification: {:?}", start.elapsed());
}
