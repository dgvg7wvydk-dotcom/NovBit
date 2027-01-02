#![forbid(unsafe_code)]

use crate::transaction_intent::Id;

use novbit_quantum_shield::quantum::{
    HybridPublicKey,
    key_id,
};

pub const OWNER_FORMAT_VERSION: u8 = 1;

pub const OWNER_ALGORITHM_HYBRID: u8 = 1;

pub const OWNER_ENCODED_SIZE: usize = 42;

const MAGIC: &[u8; 8] = b"NOVBOWNR";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerError {
    InvalidLength,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedAlgorithm,
    InvalidIdentity,
    OwnerMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybridOwner {
    identity: Id,
}

impl HybridOwner {

    pub fn from_identity(
        identity: Id,
    ) -> Result<Self, OwnerError> {

        if identity == [0; 32] {
            return Err(
                OwnerError::InvalidIdentity
            );
        }

        Ok(Self {
            identity,
        })
    }

    pub fn from_public_key(
        public: &HybridPublicKey,
    ) -> Result<Self, OwnerError> {

        Self::from_identity(
            key_id(public)
        )
    }

    pub fn identity(&self) -> Id {
        self.identity
    }

    pub fn verify_public_key(
        &self,
        public: &HybridPublicKey,
    ) -> Result<(), OwnerError> {

        if key_id(public) != self.identity {
            return Err(
                OwnerError::OwnerMismatch
            );
        }

        Ok(())
    }

    pub fn encode(
        &self,
    ) -> [u8; OWNER_ENCODED_SIZE] {

        let mut bytes =
            [0u8; OWNER_ENCODED_SIZE];

        bytes[..8].copy_from_slice(MAGIC);

        bytes[8] = OWNER_FORMAT_VERSION;

        bytes[9] = OWNER_ALGORITHM_HYBRID;

        bytes[10..42].copy_from_slice(
            &self.identity
        );

        bytes
    }

    pub fn decode(
        bytes: &[u8],
    ) -> Result<Self, OwnerError> {

        if bytes.len() != OWNER_ENCODED_SIZE {
            return Err(
                OwnerError::InvalidLength
            );
        }

        if &bytes[..8] != MAGIC {
            return Err(
                OwnerError::InvalidMagic
            );
        }

        if bytes[8] != OWNER_FORMAT_VERSION {
            return Err(
                OwnerError::UnsupportedVersion
            );
        }

        if bytes[9] != OWNER_ALGORITHM_HYBRID {
            return Err(
                OwnerError::UnsupportedAlgorithm
            );
        }

        let mut identity = [0u8; 32];

        identity.copy_from_slice(
            &bytes[10..42]
        );

        Self::from_identity(identity)
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    use novbit_quantum_shield::quantum::{
        generate_keys,
    };

    #[test]
    fn owner_roundtrip() {

        let owner =
            HybridOwner::from_identity(
                [7; 32]
            ).unwrap();

        let encoded = owner.encode();

        assert_eq!(
            HybridOwner::decode(
                &encoded
            ).unwrap(),
            owner,
        );
    }

    #[test]
    fn canonical_encoding() {

        let owner =
            HybridOwner::from_identity(
                [7; 32]
            ).unwrap();

        let bytes = owner.encode();

        assert_eq!(&bytes[..8], MAGIC);

        assert_eq!(bytes[8], 1);

        assert_eq!(bytes[9], 1);

        assert_eq!(&bytes[10..], &[7; 32]);
    }

    #[test]
    fn null_identity_rejected() {

        assert_eq!(
            HybridOwner::from_identity(
                [0; 32]
            ),
            Err(OwnerError::InvalidIdentity),
        );
    }

    #[test]
    fn null_encoded_identity_rejected() {

        let owner =
            HybridOwner::from_identity(
                [7; 32]
            ).unwrap();

        let mut bytes = owner.encode();

        bytes[10..].fill(0);

        assert_eq!(
            HybridOwner::decode(&bytes),
            Err(OwnerError::InvalidIdentity),
        );
    }

    #[test]
    fn truncated_encoding_rejected() {

        let owner =
            HybridOwner::from_identity(
                [7; 32]
            ).unwrap();

        let bytes = owner.encode();

        for length in 0..OWNER_ENCODED_SIZE {

            assert_eq!(
                HybridOwner::decode(
                    &bytes[..length]
                ),
                Err(OwnerError::InvalidLength),
            );
        }
    }

    #[test]
    fn trailing_bytes_rejected() {

        let owner =
            HybridOwner::from_identity(
                [7; 32]
            ).unwrap();

        let mut bytes =
            owner.encode().to_vec();

        bytes.push(0);

        assert_eq!(
            HybridOwner::decode(&bytes),
            Err(OwnerError::InvalidLength),
        );
    }

    #[test]
    fn wrong_magic_rejected() {

        let owner =
            HybridOwner::from_identity(
                [7; 32]
            ).unwrap();

        let mut bytes = owner.encode();

        bytes[0] ^= 1;

        assert_eq!(
            HybridOwner::decode(&bytes),
            Err(OwnerError::InvalidMagic),
        );
    }

    #[test]
    fn unknown_version_rejected() {

        let owner =
            HybridOwner::from_identity(
                [7; 32]
            ).unwrap();

        let mut bytes = owner.encode();

        bytes[8] = 2;

        assert_eq!(
            HybridOwner::decode(&bytes),
            Err(OwnerError::UnsupportedVersion),
        );
    }

    #[test]
    fn unknown_algorithm_rejected() {

        let owner =
            HybridOwner::from_identity(
                [7; 32]
            ).unwrap();

        let mut bytes = owner.encode();

        bytes[9] = 0;

        assert_eq!(
            HybridOwner::decode(&bytes),
            Err(OwnerError::UnsupportedAlgorithm),
        );
    }

    #[test]
    fn real_hybrid_key_binding() {

        let (public, _) =
            generate_keys().unwrap();

        let owner =
            HybridOwner::from_public_key(
                &public
            ).unwrap();

        assert_eq!(
            owner.identity(),
            key_id(&public),
        );

        assert!(
            owner.verify_public_key(
                &public
            ).is_ok()
        );
    }

    #[test]
    fn different_owner_rejected() {

        let (first, _) =
            generate_keys().unwrap();

        let (second, _) =
            generate_keys().unwrap();

        let owner =
            HybridOwner::from_public_key(
                &first
            ).unwrap();

        assert_eq!(
            owner.verify_public_key(&second),
            Err(OwnerError::OwnerMismatch),
        );
    }

    #[test]
    fn quantum_key_substitution_rejected() {

        let (mut public, _) =
            generate_keys().unwrap();

        let owner =
            HybridOwner::from_public_key(
                &public
            ).unwrap();

        public.quantum[0] ^= 1;

        assert_eq!(
            owner.verify_public_key(&public),
            Err(OwnerError::OwnerMismatch),
        );
    }

    #[test]
    fn classical_key_substitution_rejected() {

        let (mut public, _) =
            generate_keys().unwrap();

        let owner =
            HybridOwner::from_public_key(
                &public
            ).unwrap();

        public.classical[0] ^= 1;

        assert_eq!(
            owner.verify_public_key(&public),
            Err(OwnerError::OwnerMismatch),
        );
    }

    #[test]
    fn decoded_owner_keeps_key_binding() {

        let (public, _) =
            generate_keys().unwrap();

        let owner =
            HybridOwner::from_public_key(
                &public
            ).unwrap();

        let restored =
            HybridOwner::decode(
                &owner.encode()
            ).unwrap();

        assert!(
            restored.verify_public_key(
                &public
            ).is_ok()
        );
    }
}