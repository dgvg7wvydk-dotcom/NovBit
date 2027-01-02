use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::quantum::{
    HybridPublicKey,
    HybridSecretKey,
    HybridSignature,
    key_id,
    sign,
    verify,
};

pub type Id = [u8; 32];

pub const NETWORK: &[u8] =
    b"NOVBIT-QUANTUM-TESTNET-V1";

pub const VERSION: u32 = 1;

pub const MAX_VALIDITY: u64 = 3600;

const DOMAIN: &[u8] =
    b"NOVBIT-QUANTUM-AUTHORIZATION-V1";

#[derive(Clone, Debug)]
pub struct Authorization {
    pub network: Vec<u8>,
    pub version: u32,
    pub owner: Id,
    pub intent: Id,
    pub nonce: u64,
    pub valid_from: u64,
    pub expires_at: u64,
}

impl Authorization {

    pub fn new(
        owner: Id,
        intent: Id,
        nonce: u64,
        valid_from: u64,
        expires_at: u64,
    ) -> Self {

        Self {
            network: NETWORK.to_vec(),
            version: VERSION,
            owner,
            intent,
            nonce,
            valid_from,
            expires_at,
        }
    }

    pub fn canonical_bytes(
        &self
    ) -> Result<Vec<u8>, &'static str> {

        if self.network != NETWORK {
            return Err("wrong network");
        }

        if self.version != VERSION {
            return Err("wrong version");
        }

        if self.owner == [0; 32] {
            return Err("invalid owner");
        }

        if self.intent == [0; 32] {
            return Err("invalid intent");
        }

        if self.nonce == 0 {
            return Err("invalid nonce");
        }

        if self.valid_from == 0 {
            return Err("invalid starting time");
        }

        let duration = self.expires_at
            .checked_sub(self.valid_from)
            .ok_or("invalid expiration")?;

        if duration == 0 || duration > MAX_VALIDITY {
            return Err("invalid validity period");
        }

        let mut bytes = Vec::new();

        bytes.extend_from_slice(DOMAIN);

        bytes.extend_from_slice(
            &(self.network.len() as u64).to_le_bytes()
        );

        bytes.extend_from_slice(&self.network);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&self.owner);
        bytes.extend_from_slice(&self.intent);
        bytes.extend_from_slice(&self.nonce.to_le_bytes());

        bytes.extend_from_slice(
            &self.valid_from.to_le_bytes()
        );

        bytes.extend_from_slice(
            &self.expires_at.to_le_bytes()
        );

        Ok(bytes)
    }

    pub fn id(&self) -> Result<Id, &'static str> {

        let bytes = self.canonical_bytes()?;

        Ok(Sha256::digest(bytes).into())
    }
}

#[derive(Clone)]
pub struct SignedAuthorization {

    pub authorization: Authorization,

    pub signature: HybridSignature,
}

pub fn authorize(
    authorization: Authorization,
    public: &HybridPublicKey,
    secret: &HybridSecretKey,
) -> Result<SignedAuthorization, &'static str> {

    if authorization.owner != key_id(public) {
        return Err("wrong owner");
    }

    let bytes = authorization.canonical_bytes()?;

    let signature = sign(public, secret, &bytes)?;

    Ok(SignedAuthorization {
        authorization,
        signature,
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayRegistry {

    nonces: HashMap<Id, u64>,

    accepted: HashSet<Id>,
}

impl ReplayRegistry {

    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_nonce(&self, owner: &Id) -> u64 {

        self.nonces.get(owner).copied().unwrap_or(0)
    }

    pub fn accepted_count(&self) -> usize {
        self.accepted.len()
    }

    pub fn contains(&self, id: &Id) -> bool {
        self.accepted.contains(id)
    }

    pub fn apply(
        &mut self,
        signed: &SignedAuthorization,
        public: &HybridPublicKey,
        now: u64,
    ) -> Result<Id, &'static str> {

        let auth = &signed.authorization;

        let bytes = auth.canonical_bytes()?;

        if auth.owner != key_id(public) {
            return Err("wrong owner");
        }

        if now < auth.valid_from {
            return Err("authorization not yet valid");
        }

        if now >= auth.expires_at {
            return Err("authorization expired");
        }

        let id = auth.id()?;

        if self.accepted.contains(&id) {
            return Err("authorization already accepted");
        }

        let expected = self.last_nonce(&auth.owner)
            .checked_add(1)
            .ok_or("nonce exhausted")?;

        if auth.nonce != expected {
            return Err("wrong nonce");
        }

        if !verify(public, &bytes, &signed.signature) {
            return Err("invalid hybrid signature");
        }

        self.nonces.insert(auth.owner, auth.nonce);

        self.accepted.insert(id);

        Ok(id)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::quantum::generate_keys;

    const NOW: u64 = 100_000;

    fn fixture() -> (
        HybridPublicKey,
        HybridSecretKey,
        SignedAuthorization,
    ) {

        let (public, secret) = generate_keys().unwrap();

        let auth = Authorization::new(
            key_id(&public),
            [7; 32],
            1,
            NOW,
            NOW + 600,
        );

        let signed =
            authorize(auth, &public, &secret).unwrap();

        (public, secret, signed)
    }

    fn reject(
        registry: &mut ReplayRegistry,
        signed: &SignedAuthorization,
        public: &HybridPublicKey,
        now: u64,
    ) {

        let before = registry.clone();

        assert!(registry.apply(signed, public, now).is_err());

        assert_eq!(*registry, before);
    }

    #[test]
    fn replay_01_valid_authorization() {

        let (public, _, signed) = fixture();

        let mut registry = ReplayRegistry::new();

        assert!(registry.apply(&signed, &public, NOW).is_ok());

        assert_eq!(registry.accepted_count(), 1);
    }

    #[test]
    fn replay_02_exact_replay() {

        let (public, _, signed) = fixture();

        let mut registry = ReplayRegistry::new();

        registry.apply(&signed, &public, NOW).unwrap();

        reject(&mut registry, &signed, &public, NOW);
    }

    #[test]
    fn replay_03_resigned_authorization() {

        let (public, secret, signed) = fixture();

        let mut registry = ReplayRegistry::new();

        registry.apply(&signed, &public, NOW).unwrap();

        let second = authorize(
            signed.authorization.clone(),
            &public,
            &secret,
        ).unwrap();

        reject(&mut registry, &second, &public, NOW);
    }

    #[test]
    fn replay_04_nonce_reuse_different_intent() {

        let (public, secret, signed) = fixture();

        let mut registry = ReplayRegistry::new();

        registry.apply(&signed, &public, NOW).unwrap();

        let mut auth = signed.authorization.clone();

        auth.intent = [8; 32];

        let second = authorize(
            auth, &public, &secret
        ).unwrap();

        reject(&mut registry, &second, &public, NOW);
    }

    #[test]
    fn replay_05_next_nonce() {

        let (public, secret, signed) = fixture();

        let mut registry = ReplayRegistry::new();

        registry.apply(&signed, &public, NOW).unwrap();

        let mut auth = signed.authorization.clone();

        auth.nonce = 2;

        auth.intent = [8; 32];

        let second = authorize(
            auth, &public, &secret
        ).unwrap();

        assert!(registry.apply(&second, &public, NOW).is_ok());

        assert_eq!(registry.last_nonce(&key_id(&public)), 2);
    }

    #[test]
    fn replay_06_skipped_nonce() {

        let (public, secret, signed) = fixture();

        let mut auth = signed.authorization.clone();

        auth.nonce = 3;

        let second = authorize(
            auth, &public, &secret
        ).unwrap();

        reject(
            &mut ReplayRegistry::new(),
            &second, &public, NOW
        );
    }

    #[test]
    fn replay_07_wrong_network() {

        let (public, _, mut signed) = fixture();

        signed.authorization.network = b"OTHER".to_vec();

        reject(
            &mut ReplayRegistry::new(),
            &signed, &public, NOW
        );
    }

    #[test]
    fn replay_08_wrong_version() {

        let (public, _, mut signed) = fixture();

        signed.authorization.version = 2;

        reject(
            &mut ReplayRegistry::new(),
            &signed, &public, NOW
        );
    }

    #[test]
    fn replay_09_modified_intent() {

        let (public, _, mut signed) = fixture();

        signed.authorization.intent = [9; 32];

        reject(
            &mut ReplayRegistry::new(),
            &signed, &public, NOW
        );
    }

    #[test]
    fn replay_10_wrong_owner() {

        let (_, _, signed) = fixture();

        let (other, _) = generate_keys().unwrap();

        reject(
            &mut ReplayRegistry::new(),
            &signed, &other, NOW
        );
    }

    #[test]
    fn replay_11_expired() {

        let (public, _, signed) = fixture();

        reject(
            &mut ReplayRegistry::new(),
            &signed, &public, NOW + 600
        );
    }

    #[test]
    fn replay_12_not_yet_valid() {

        let (public, _, signed) = fixture();

        reject(
            &mut ReplayRegistry::new(),
            &signed, &public, NOW - 1
        );
    }

    #[test]
    fn replay_13_modified_expiration() {

        let (public, _, mut signed) = fixture();

        signed.authorization.expires_at += 1;

        reject(
            &mut ReplayRegistry::new(),
            &signed, &public, NOW
        );
    }

    #[test]
    fn replay_14_excessive_validity() {

        let (public, secret, signed) = fixture();

        let mut auth = signed.authorization.clone();

        auth.expires_at = NOW + MAX_VALIDITY + 1;

        assert!(authorize(
            auth, &public, &secret
        ).is_err());
    }

    #[test]
    fn replay_15_zero_nonce() {

        let (public, secret, signed) = fixture();

        let mut auth = signed.authorization.clone();

        auth.nonce = 0;

        assert!(authorize(
            auth, &public, &secret
        ).is_err());
    }

    #[test]
    fn replay_16_classical_signature_forgery() {

        let (public, _, mut signed) = fixture();

        signed.signature.classical[0] ^= 1;

        reject(
            &mut ReplayRegistry::new(),
            &signed, &public, NOW
        );
    }

    #[test]
    fn replay_17_quantum_signature_forgery() {

        let (public, _, mut signed) = fixture();

        signed.signature.quantum[0] ^= 1;

        reject(
            &mut ReplayRegistry::new(),
            &signed, &public, NOW
        );
    }

    #[test]
    fn replay_18_independent_owners() {

        let (first, _, a) = fixture();

        let (second, _, b) = fixture();

        let mut registry = ReplayRegistry::new();

        registry.apply(&a, &first, NOW).unwrap();

        registry.apply(&b, &second, NOW).unwrap();

        assert_eq!(registry.accepted_count(), 2);

        assert_eq!(registry.last_nonce(&key_id(&first)), 1);

        assert_eq!(registry.last_nonce(&key_id(&second)), 1);
    }

    #[test]
    fn replay_19_invalid_expiration() {

        let (_, _, signed) = fixture();

        let mut auth = signed.authorization.clone();

        auth.expires_at = NOW - 1;

        assert!(auth.canonical_bytes().is_err());
    }

    #[test]
    fn replay_20_zero_intent() {

        let (_, _, signed) = fixture();

        let mut auth = signed.authorization.clone();

        auth.intent = [0; 32];

        assert!(auth.canonical_bytes().is_err());
    }

    #[test]
    fn replay_21_stable_identifier() {

        let (_, _, signed) = fixture();

        assert_eq!(
            signed.authorization.id().unwrap(),
            signed.authorization.clone().id().unwrap()
        );
    }

    #[test]
    fn replay_22_invalid_attempt_does_not_consume_nonce() {

        let (public, _, signed) = fixture();

        let mut forged = signed.clone();

        forged.signature.quantum[0] ^= 1;

        let mut registry = ReplayRegistry::new();

        reject(&mut registry, &forged, &public, NOW);

        assert_eq!(registry.last_nonce(&key_id(&public)), 0);

        assert!(registry.apply(&signed, &public, NOW).is_ok());
    }

    #[test]
    fn replay_23_nonce_overflow() {

        let (public, _, signed) = fixture();

        let mut registry = ReplayRegistry::new();

        registry.nonces.insert(key_id(&public), u64::MAX);

        reject(&mut registry, &signed, &public, NOW);
    }

    #[test]
    fn replay_24_performance_report() {

        let (public, _, signed) = fixture();

        let mut registry = ReplayRegistry::new();

        let start = std::time::Instant::now();

        let id = registry.apply(
            &signed, &public, NOW
        ).unwrap();

        println!(
            "Hybrid authorization validation: {:?}",
            start.elapsed()
        );

        assert!(registry.contains(&id));

        reject(&mut registry, &signed, &public, NOW);

        println!("Replay protection: OK");

        println!("Atomic rejection: OK");

        println!("Historical funds: NOT USED");

        println!("Quantum replay prototype: OK");
    }
}
#[path = "quantum_persistence.rs"]
pub mod quantum_persistence;
