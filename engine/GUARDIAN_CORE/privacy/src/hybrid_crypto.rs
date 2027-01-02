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

    let classical = {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);

        rand_core::RngCore::try_fill_bytes(
            &mut rand_core::OsRng,
            &mut seed[..],
        )
        .map_err(|_| "Secure randomness failure")?;

        SigningKey::from_bytes(&seed)
    };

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
) -> Result<zeroize::Zeroizing<Vec<u8>>, &'static str> {

    if message.is_empty() {

        return Err("empty message");
    }

    if message.len() > MAX_MESSAGE_SIZE {

        return Err("message too large");
    }

    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(DOMAIN.len() + 40 + message.len()));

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

