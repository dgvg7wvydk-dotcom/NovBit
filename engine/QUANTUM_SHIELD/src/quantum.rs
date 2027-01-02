use fips204::ml_dsa_65;

use fips204::traits::{
    SerDes,
    Signer as QuantumSigner,
    Verifier as QuantumVerifier,
};

use ed25519_dalek::{
    SigningKey,
    VerifyingKey,
    Signature,
    Signer as ClassicalSigner,
};

use rand::rngs::OsRng;

use sha2::{Digest, Sha256};

pub const PUBLIC_KEY_SIZE: usize = 1952;

pub const QUANTUM_SIGNATURE_SIZE: usize = 3309;

pub const MAX_MESSAGE_SIZE: usize = 1_048_576;

const CONTEXT: &[u8] = b"NOVBIT-QUANTUM-V1";

const DOMAIN: &[u8] =
    b"NOVBIT-HYBRID-SIGNATURE-EXPERIMENTAL-V1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublicKey {

    pub classical: [u8; 32],

    pub quantum: [u8; PUBLIC_KEY_SIZE],
}

pub struct HybridSecretKey {

    classical: SigningKey,

    quantum: ml_dsa_65::PrivateKey,
}

#[derive(Clone)]
pub struct HybridSignature {

    pub classical: [u8; 64],

    pub quantum: [u8; QUANTUM_SIGNATURE_SIZE],
}

pub fn generate_keys()
    -> Result<(HybridPublicKey, HybridSecretKey), &'static str>
{

    let classical = SigningKey::generate(&mut OsRng);

    let (quantum_public, quantum_secret) =
        ml_dsa_65::try_keygen()
            .map_err(|_| "quantum key generation failed")?;

    let public = HybridPublicKey {

        classical: classical.verifying_key().to_bytes(),

        quantum: quantum_public.into_bytes(),
    };

    let secret = HybridSecretKey {

        classical,

        quantum: quantum_secret,
    };

    Ok((public, secret))
}

/// PHASE1, wallet. The same two secrets always give the same key: a backup can restore it.
/// Both secrets must be independent and uniform; the caller derives them from one 256-bit seed.
pub fn keys_from_secrets(classical: &[u8; 32], quantum: &[u8; 32]) -> (HybridPublicKey, HybridSecretKey) {
    use fips204::traits::KeyGen;
    let classical = SigningKey::from_bytes(classical);
    let (quantum_public, quantum) = ml_dsa_65::KG::keygen_from_seed(quantum);
    (
        HybridPublicKey { classical: classical.verifying_key().to_bytes(), quantum: quantum_public.into_bytes() },
        HybridSecretKey { classical, quantum },
    )
}

pub fn key_id(public: &HybridPublicKey) -> [u8; 32] {

    let mut hash = Sha256::new();

    hash.update(b"NOVBIT-HYBRID-KEY-ID-V1");

    hash.update(public.classical);

    hash.update(public.quantum);

    hash.finalize().into()
}

fn payload(
    public: &HybridPublicKey,
    message: &[u8]
) -> Result<Vec<u8>, &'static str> {

    if message.is_empty() {

        return Err("empty message");
    }

    if message.len() > MAX_MESSAGE_SIZE {

        return Err("message too large");
    }

    let mut bytes = Vec::new();

    bytes.extend_from_slice(DOMAIN);

    bytes.extend_from_slice(&key_id(public));

    bytes.extend_from_slice(
        &(message.len() as u64).to_le_bytes()
    );

    bytes.extend_from_slice(message);

    Ok(bytes)
}

pub fn sign(
    public: &HybridPublicKey,
    secret: &HybridSecretKey,
    message: &[u8]
) -> Result<HybridSignature, &'static str> {

    let bytes = payload(public, message)?;

    let classical =
        secret.classical.sign(&bytes).to_bytes();

    let quantum = secret.quantum
        .try_sign(&bytes, CONTEXT)
        .map_err(|_| "quantum signature failed")?;

    let signature = HybridSignature {

        classical,

        quantum,
    };

    if !verify(public, message, &signature) {

        return Err("key mismatch or signature failure");
    }

    Ok(signature)
}

pub fn verify(
    public: &HybridPublicKey,
    message: &[u8],
    signature: &HybridSignature
) -> bool {

    let bytes = match payload(public, message) {

        Ok(value) => value,

        Err(_) => return false,
    };

    let classical =
        match VerifyingKey::from_bytes(&public.classical) {

            Ok(key) => key,

            Err(_) => return false,
        };

    if classical.is_weak() {

        return false;
    }

    let classical_signature =
        Signature::from_bytes(&signature.classical);

    if classical.verify_strict(
        &bytes,
        &classical_signature
    ).is_err() {

        return false;
    }

    let quantum =
        match ml_dsa_65::PublicKey::try_from_bytes(
            public.quantum
        ) {

            Ok(key) => key,

            Err(_) => return false,
        };

    quantum.verify(
        &bytes,
        &signature.quantum,
        CONTEXT
    )
}

#[cfg(test)]
mod tests {

    use super::*;

    const MESSAGE: &[u8] =
        b"NOVBIT experimental transaction 001";

    fn fixture()
        -> (HybridPublicKey, HybridSecretKey, HybridSignature)
    {

        let (public, secret) =
            generate_keys().unwrap();

        let signature =
            sign(&public, &secret, MESSAGE).unwrap();

        (public, secret, signature)
    }

    #[test]
    fn quantum_01_key_generation() {

        assert!(generate_keys().is_ok());
    }

    #[test]
    fn quantum_02_public_key_size() {

        let (public, _) = generate_keys().unwrap();

        assert_eq!(public.quantum.len(), 1952);
    }

    #[test]
    fn quantum_03_signature_size() {

        let (_, _, signature) = fixture();

        assert_eq!(signature.quantum.len(), 3309);
    }

    #[test]
    fn quantum_04_valid_hybrid_signature() {

        let (public, _, signature) = fixture();

        assert!(verify(&public, MESSAGE, &signature));
    }

    #[test]
    fn quantum_05_modified_message() {

        let (public, _, signature) = fixture();

        assert!(!verify(
            &public,
            b"modified transaction",
            &signature
        ));
    }

    #[test]
    fn quantum_06_modified_classical_signature() {

        let (public, _, mut signature) = fixture();

        signature.classical[0] ^= 1;

        assert!(!verify(&public, MESSAGE, &signature));
    }

    #[test]
    fn quantum_07_modified_quantum_signature() {

        let (public, _, mut signature) = fixture();

        signature.quantum[0] ^= 1;

        assert!(!verify(&public, MESSAGE, &signature));
    }

    #[test]
    fn quantum_08_missing_classical_signature() {

        let (public, _, mut signature) = fixture();

        signature.classical = [0; 64];

        assert!(!verify(&public, MESSAGE, &signature));
    }

    #[test]
    fn quantum_09_missing_quantum_signature() {

        let (public, _, mut signature) = fixture();

        signature.quantum = [0; QUANTUM_SIGNATURE_SIZE];

        assert!(!verify(&public, MESSAGE, &signature));
    }

    #[test]
    fn quantum_10_wrong_classical_key() {

        let (mut public, _, signature) = fixture();

        let (other, _) = generate_keys().unwrap();

        public.classical = other.classical;

        assert!(!verify(&public, MESSAGE, &signature));
    }

    #[test]
    fn quantum_11_wrong_quantum_key() {

        let (mut public, _, signature) = fixture();

        let (other, _) = generate_keys().unwrap();

        public.quantum = other.quantum;

        assert!(!verify(&public, MESSAGE, &signature));
    }

    #[test]
    fn quantum_12_wrong_secret_key() {

        let (public, _) = generate_keys().unwrap();

        let (_, other_secret) =
            generate_keys().unwrap();

        assert!(sign(
            &public,
            &other_secret,
            MESSAGE
        ).is_err());
    }

    #[test]
    fn quantum_13_empty_message() {

        let (public, secret) =
            generate_keys().unwrap();

        assert!(sign(&public, &secret, b"").is_err());
    }

    #[test]
    fn quantum_14_oversized_message() {

        let (public, secret) =
            generate_keys().unwrap();

        let message = vec![1; MAX_MESSAGE_SIZE + 1];

        assert!(sign(
            &public,
            &secret,
            &message
        ).is_err());
    }

    #[test]
    fn quantum_15_independent_keys() {

        let (first, _) = generate_keys().unwrap();

        let (second, _) = generate_keys().unwrap();

        assert_ne!(first.classical, second.classical);

        assert_ne!(first.quantum, second.quantum);

        assert_ne!(key_id(&first), key_id(&second));
    }

    #[test]
    fn quantum_16_signature_substitution() {

        let (public, _, mut signature) = fixture();

        let (_, _, other_signature) = fixture();

        signature.quantum = other_signature.quantum;

        assert!(!verify(&public, MESSAGE, &signature));
    }

    #[test]
    fn quantum_17_key_identifier_stable() {

        let (public, _) = generate_keys().unwrap();

        assert_eq!(
            key_id(&public),
            key_id(&public.clone())
        );
    }

    #[test]
    fn quantum_18_key_identifier_binding() {

        let (mut public, _) = generate_keys().unwrap();

        let original = key_id(&public);

        public.quantum[0] ^= 1;

        assert_ne!(original, key_id(&public));
    }

    #[test]
    fn quantum_19_quantum_context_binding() {

        let (public, _, signature) = fixture();

        let bytes = payload(&public, MESSAGE).unwrap();

        let key = ml_dsa_65::PublicKey::try_from_bytes(
            public.quantum
        ).unwrap();

        assert!(key.verify(
            &bytes,
            &signature.quantum,
            CONTEXT
        ));

        assert!(!key.verify(
            &bytes,
            &signature.quantum,
            b"OTHER-NETWORK"
        ));
    }

    #[test]
    fn quantum_20_performance_report() {

        let start = std::time::Instant::now();

        let (public, secret) =
            generate_keys().unwrap();

        println!(
            "Hybrid key generation: {:?}",
            start.elapsed()
        );

        let start = std::time::Instant::now();

        let signature =
            sign(&public, &secret, MESSAGE).unwrap();

        println!(
            "Hybrid signing and self-check: {:?}",
            start.elapsed()
        );

        let start = std::time::Instant::now();

        assert!(verify(&public, MESSAGE, &signature));

        println!(
            "Hybrid verification: {:?}",
            start.elapsed()
        );

        println!("Public keys: 1984 bytes");

        println!("Signatures: 3373 bytes");

        println!("Classical signature: OK");

        println!("ML-DSA-65 signature: OK");

        println!("Historical funds: NOT USED");

        println!("Quantum Shield prototype: OK");
    }
}