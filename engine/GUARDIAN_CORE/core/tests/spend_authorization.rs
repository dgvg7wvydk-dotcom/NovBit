use ed25519_dalek::{
    SigningKey, VerifyingKey, Signature, Signer,
};
use rand::rngs::OsRng;

const NETWORK: &[u8] = b"NOVBIT-V3.1-EXPERIMENTAL";
const MAX: u64 = 21_000_000 * 100_000_000;
const VERSION: u32 = 3;

#[derive(Clone)]
struct Transaction {
    network: Vec<u8>,
    version: u32,
    input_id: [u8; 32],
    owner: [u8; 32],
    destination: [u8; 32],
    commitment: [u8; 32],
    change: [u8; 32],
    fee: u64,
    nonce: u64,
}

impl Transaction {
    fn payload(&self) -> Vec<u8> {
        let mut data = Vec::new();

        data.extend_from_slice(b"NOVBIT-SPEND-AUTH-V1");
        data.extend_from_slice(
            &(self.network.len() as u64).to_le_bytes()
        );
        data.extend_from_slice(&self.network);
        data.extend_from_slice(&self.version.to_le_bytes());
        data.extend_from_slice(&self.input_id);
        data.extend_from_slice(&self.owner);
        data.extend_from_slice(&self.destination);
        data.extend_from_slice(&self.commitment);
        data.extend_from_slice(&self.change);
        data.extend_from_slice(&self.fee.to_le_bytes());
        data.extend_from_slice(&self.nonce.to_le_bytes());

        data
    }
}

fn sign(tx: &Transaction, key: &SigningKey) -> Signature {
    key.sign(&tx.payload())
}

fn verify(
    tx: &Transaction,
    signature: &Signature,
    expected_owner: &[u8; 32],
    expected_input: &[u8; 32],
) -> bool {

    if tx.network.as_slice() != NETWORK ||
       tx.version != VERSION ||
       tx.fee > MAX ||
       tx.nonce == 0 ||
       &tx.owner != expected_owner ||
       &tx.input_id != expected_input {
        return false;
    }

    let key = match VerifyingKey::from_bytes(expected_owner) {
        Ok(key) => key,
        Err(_) => return false,
    };

    if key.is_weak() {
        return false;
    }

    key.verify_strict(&tx.payload(), signature).is_ok()
}

fn example() -> (SigningKey, Transaction) {
    let key = SigningKey::generate(&mut OsRng);
    let receiver = SigningKey::generate(&mut OsRng);

    let tx = Transaction {
        network: NETWORK.to_vec(),
        version: VERSION,
        input_id: [1u8; 32],
        owner: key.verifying_key().to_bytes(),
        destination: receiver.verifying_key().to_bytes(),
        commitment: [2u8; 32],
        change: [3u8; 32],
        fee: 100_000_000,
        nonce: 1,
    };

    (key, tx)
}

#[test]
fn legitimate_owner() {
    let (key, tx) = example();
    let sig = sign(&tx, &key);

    assert!(verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn unauthorized_signer() {
    let (_, tx) = example();
    let attacker = SigningKey::generate(&mut OsRng);
    let sig = sign(&tx, &attacker);

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn substituted_owner() {
    let (_, mut tx) = example();
    let original = tx.owner;
    let attacker = SigningKey::generate(&mut OsRng);

    tx.owner = attacker.verifying_key().to_bytes();

    let sig = sign(&tx, &attacker);

    assert!(!verify(&tx, &sig, &original, &tx.input_id));
}

#[test]
fn modified_destination() {
    let (key, mut tx) = example();
    let sig = sign(&tx, &key);

    tx.destination[0] ^= 1;

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn modified_commitment() {
    let (key, mut tx) = example();
    let sig = sign(&tx, &key);

    tx.commitment[0] ^= 1;

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn modified_change() {
    let (key, mut tx) = example();
    let sig = sign(&tx, &key);

    tx.change[0] ^= 1;

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn modified_fee() {
    let (key, mut tx) = example();
    let sig = sign(&tx, &key);

    tx.fee += 1;

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn modified_input() {
    let (key, mut tx) = example();
    let sig = sign(&tx, &key);

    tx.input_id[0] ^= 1;

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn wrong_registered_input() {
    let (key, tx) = example();
    let sig = sign(&tx, &key);

    assert!(!verify(&tx, &sig, &tx.owner, &[9u8; 32]));
}

#[test]
fn modified_nonce() {
    let (key, mut tx) = example();
    let sig = sign(&tx, &key);

    tx.nonce += 1;

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn cross_network_rejected() {
    let (key, mut tx) = example();

    tx.network = b"OTHER-NETWORK".to_vec();

    let sig = sign(&tx, &key);

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn wrong_version() {
    let (key, mut tx) = example();

    tx.version = 99;

    let sig = sign(&tx, &key);

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn excessive_fee() {
    let (key, mut tx) = example();

    tx.fee = MAX + 1;

    let sig = sign(&tx, &key);

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn zero_nonce() {
    let (key, mut tx) = example();

    tx.nonce = 0;

    let sig = sign(&tx, &key);

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn corrupted_signature() {
    let (key, tx) = example();
    let mut bytes = sign(&tx, &key).to_bytes();

    bytes[0] ^= 1;

    let sig = Signature::from_bytes(&bytes);

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn empty_signature() {
    let (_, tx) = example();
    let sig = Signature::from_bytes(&[0u8; 64]);

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn weak_public_key() {
    let (key, mut tx) = example();

    tx.owner = [0u8; 32];

    let sig = sign(&tx, &key);

    assert!(!verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn authorization_alone_does_not_prevent_replay() {
    let (key, tx) = example();
    let sig = sign(&tx, &key);

    assert!(verify(&tx, &sig, &tx.owner, &tx.input_id));
    assert!(verify(&tx, &sig, &tx.owner, &tx.input_id));
}

#[test]
fn performance() {
    let (key, tx) = example();

    let start = std::time::Instant::now();
    let sig = sign(&tx, &key);

    println!("Signature generation: {:?}", start.elapsed());

    let start = std::time::Instant::now();

    assert!(verify(&tx, &sig, &tx.owner, &tx.input_id));

    println!("Signature verification: {:?}", start.elapsed());
    println!("Signature bytes: {}", sig.to_bytes().len());
}
