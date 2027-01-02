
use crate::hybrid_crypto::{
    self,
    HybridPublicKey,
    HybridSignature,
    PUBLIC_KEY_SIZE,
    QUANTUM_SIGNATURE_SIZE,
};

use ed25519_dalek::{
    Signature,
    SigningKey,
    VerifyingKey,
    Signer,
};

use std::fs;

const MESSAGE: &[u8] =
    b"NOVBIT/R1B-R8/EXPERIMENTAL-COMPATIBILITY";

const MAGIC: &[u8; 8] = b"NOVBCMP1";

const FIXTURE_LEN: usize =
    8 + 32 + PUBLIC_KEY_SIZE + 32 + 64
    + QUANTUM_SIGNATURE_SIZE;

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);

    let mut result = [0u8; N];

    for i in 0..N {
        result[i] = u8::from_str_radix(
            &text[i * 2..i * 2 + 2],
            16,
        ).unwrap();
    }

    result
}

fn reference_key() -> SigningKey {
    let seed = zeroize::Zeroizing::new(
        hex::<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    );

    SigningKey::from_bytes(&seed)
}

fn reference_signature() -> Signature {
    Signature::from_bytes(
        &hex::<64>("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    )
}

#[test]
fn compat_01_rfc8032_public_key() {
    let expected = hex::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");

    assert_eq!(
        reference_key().verifying_key().to_bytes(),
        expected
    );
}

#[test]
fn compat_02_rfc8032_signature() {
    let actual = reference_key().sign(b"");

    assert_eq!(
        actual.to_bytes(),
        reference_signature().to_bytes()
    );
}

#[test]
fn compat_03_rfc8032_verification() {
    assert!(
        reference_key()
            .verifying_key()
            .verify_strict(b"", &reference_signature())
            .is_ok()
    );
}

#[test]
fn compat_04_modified_signature() {
    let mut bytes = reference_signature().to_bytes();

    bytes[10] ^= 1;

    let signature = Signature::from_bytes(&bytes);

    assert!(
        reference_key()
            .verifying_key()
            .verify_strict(b"", &signature)
            .is_err()
    );
}

#[test]
fn compat_05_noncanonical_scalar() {
    let mut bytes = reference_signature().to_bytes();

    bytes[32..].fill(255);

    let signature = Signature::from_bytes(&bytes);

    assert!(
        reference_key()
            .verifying_key()
            .verify_strict(b"", &signature)
            .is_err()
    );
}

#[test]
fn compat_06_weak_public_key() {
    let mut identity = [0u8; 32];

    identity[0] = 1;

    let key = VerifyingKey::from_bytes(&identity)
        .expect("canonical identity must be decoded");

    assert!(key.is_weak());

    let mut forged = [0u8; 64];

    forged[0] = 1;

    let signature = Signature::from_bytes(&forged);

    assert!(
        key.verify_strict(MESSAGE, &signature).is_err()
    );
}

#[test]
fn compat_07_wrong_message() {
    assert!(
        reference_key()
            .verifying_key()
            .verify_strict(MESSAGE, &reference_signature())
            .is_err()
    );
}

#[test]
fn compat_08_export_hybrid_fixture() {
    let path = std::env::var("NOVBIT_COMPAT_OUTPUT")
        .expect("missing output path");

    let (public, secret) =
        hybrid_crypto::generate_keys().unwrap();

    let signature =
        hybrid_crypto::sign(&public, &secret, MESSAGE)
            .unwrap();

    assert!(
        hybrid_crypto::verify(
            &public,
            MESSAGE,
            &signature,
        )
    );

    let mut bytes = Vec::with_capacity(FIXTURE_LEN);

    bytes.extend_from_slice(MAGIC);

    bytes.extend_from_slice(&public.classical);

    bytes.extend_from_slice(&public.quantum);

    bytes.extend_from_slice(
        &hybrid_crypto::key_id(&public)
    );

    bytes.extend_from_slice(&signature.classical);

    bytes.extend_from_slice(&signature.quantum);

    assert_eq!(bytes.len(), FIXTURE_LEN);

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();

    use std::io::Write;

    file.write_all(&bytes).unwrap();

    file.sync_all().unwrap();
}

fn import_fixture() -> (
    HybridPublicKey,
    [u8; 32],
    HybridSignature,
) {
    let path = std::env::var("NOVBIT_COMPAT_INPUT")
        .expect("missing input path");

    let metadata = fs::metadata(&path).unwrap();

    assert_eq!(metadata.len(), FIXTURE_LEN as u64);

    let bytes = fs::read(path).unwrap();

    assert_eq!(bytes.len(), FIXTURE_LEN);

    assert_eq!(&bytes[..8], MAGIC);

    let mut offset = 8;

    fn take<const N: usize>(
        bytes: &[u8],
        offset: &mut usize,
    ) -> [u8; N] {
        let end = *offset + N;

        let result = bytes[*offset..end]
            .try_into()
            .unwrap();

        *offset = end;

        result
    }

    let classical = take::<32>(&bytes, &mut offset);

    let quantum =
        take::<PUBLIC_KEY_SIZE>(&bytes, &mut offset);

    let key_id = take::<32>(&bytes, &mut offset);

    let classical_sig =
        take::<64>(&bytes, &mut offset);

    let quantum_sig =
        take::<QUANTUM_SIGNATURE_SIZE>(
            &bytes,
            &mut offset,
        );

    assert_eq!(offset, bytes.len());

    (
        HybridPublicKey {
            classical,
            quantum,
        },
        key_id,
        HybridSignature {
            classical: classical_sig,
            quantum: quantum_sig,
        },
    )
}

#[test]
fn compat_09_import_hybrid_signature() {
    let (public, _, signature) = import_fixture();

    assert!(
        hybrid_crypto::verify(
            &public,
            MESSAGE,
            &signature,
        )
    );
}

#[test]
fn compat_10_import_key_identifier() {
    let (public, key_id, _) = import_fixture();

    assert_eq!(
        hybrid_crypto::key_id(&public),
        key_id
    );
}

#[test]
fn compat_11_import_classical_corruption() {
    let (public, _, mut signature) = import_fixture();

    signature.classical[0] ^= 1;

    assert!(
        !hybrid_crypto::verify(
            &public,
            MESSAGE,
            &signature,
        )
    );
}

#[test]
fn compat_12_import_quantum_corruption() {
    let (public, _, mut signature) = import_fixture();

    signature.quantum[0] ^= 1;

    assert!(
        !hybrid_crypto::verify(
            &public,
            MESSAGE,
            &signature,
        )
    );
}

#[test]
fn compat_13_import_wrong_message() {
    let (public, _, signature) = import_fixture();

    assert!(
        !hybrid_crypto::verify(
            &public,
            b"NOVBIT/INVALID-MESSAGE",
            &signature,
        )
    );
}