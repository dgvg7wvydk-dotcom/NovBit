use crate::secure_anchor_r1c04::TrustedState;

use crate::local_anchor_r1c05::LocalAnchorStore;

use rand_core::{OsRng, RngCore};

use sha2::{Digest, Sha256};

use zeroize::Zeroizing;

const DOMAIN: &[u8] =
    b"NOVBIT/CHAIN-ANCHOR/COMMITMENT/V1";

const MAGIC: &[u8; 8] = b"NOVBCHA1";

pub const VERSION: u8 = 1;

pub const PUBLIC_SIZE: usize = 41;

pub type NetworkId = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainAnchorError {
    InvalidNetwork,
    InvalidState,
    InvalidFormat,
    UnsupportedVersion,
    Randomness,
    Storage,
    MissingState,
    RegistryMismatch,
    CommitmentMismatch,
    Rollback,
    UnverifiedAdvance,
}

// Public commitment only.
// This is NOT a blockchain inclusion proof.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicCheckpoint {
    commitment: [u8; 32],
}

impl PublicCheckpoint {

    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    pub fn encode(&self) -> [u8; PUBLIC_SIZE] {

        let mut bytes = [0u8; PUBLIC_SIZE];

        bytes[..8].copy_from_slice(MAGIC);

        bytes[8] = VERSION;

        bytes[9..].copy_from_slice(
            &self.commitment,
        );

        bytes
    }

    pub fn decode(
        bytes: &[u8],
    ) -> Result<Self, ChainAnchorError> {

        if bytes.len() != PUBLIC_SIZE
            || &bytes[..8] != MAGIC
        {
            return Err(
                ChainAnchorError::InvalidFormat,
            );
        }

        if bytes[8] != VERSION {
            return Err(
                ChainAnchorError::UnsupportedVersion,
            );
        }

        let commitment: [u8; 32] =
            bytes[9..].try_into().unwrap();

        if commitment == [0; 32] {
            return Err(
                ChainAnchorError::InvalidFormat,
            );
        }

        Ok(Self { commitment })
    }
}

// Private opening. Do not publish this structure.
// Persistent backup of the opening is not yet
// implemented.

pub struct PrivateOpening {
    network: NetworkId,
    state: TrustedState,
    salt: Zeroizing<[u8; 32]>,
}

fn validate(
    network: &NetworkId,
    state: TrustedState,
) -> Result<(), ChainAnchorError> {

    if *network == [0; 32] {
        return Err(
            ChainAnchorError::InvalidNetwork,
        );
    }

    if state.registry == [0; 32]
        || state.anchor.digest == [0; 32]
        || state.anchor.generation == 0
        || state.anchor.generation > 65536
    {
        return Err(
            ChainAnchorError::InvalidState,
        );
    }

    Ok(())
}

fn calculate(
    network: &NetworkId,
    state: TrustedState,
    salt: &[u8; 32],
) -> [u8; 32] {

    let mut hash = Sha256::new();

    hash.update(DOMAIN);

    hash.update([VERSION]);

    hash.update(network);

    hash.update(state.registry);

    hash.update(
        state.anchor.generation.to_be_bytes(),
    );

    hash.update(state.anchor.digest);

    hash.update(salt);

    hash.finalize().into()
}

pub fn prepare_checkpoint(
    network: NetworkId,
    state: TrustedState,
) -> Result<
    (PublicCheckpoint, PrivateOpening),
    ChainAnchorError,
> {

    validate(&network, state)?;

    let mut salt = Zeroizing::new([0u8; 32]);

    OsRng.try_fill_bytes(&mut salt[..])
        .map_err(|_| ChainAnchorError::Randomness)?;

    if *salt == [0; 32] {
        return Err(
            ChainAnchorError::Randomness,
        );
    }

    let commitment = calculate(
        &network,
        state,
        &salt,
    );

    if commitment == [0; 32] {
        return Err(
            ChainAnchorError::InvalidFormat,
        );
    }

    Ok((
        PublicCheckpoint { commitment },
        PrivateOpening {
            network,
            state,
            salt,
        },
    ))
}

pub fn prepare_from_store(
    network: NetworkId,
    store: &LocalAnchorStore,
) -> Result<
    (PublicCheckpoint, PrivateOpening),
    ChainAnchorError,
> {

    let state = store.inspect()
        .map_err(|_| ChainAnchorError::Storage)?
        .ok_or(ChainAnchorError::MissingState)?;

    prepare_checkpoint(network, state)
}

// Verifies the commitment opening only.
// Does not establish publication, consensus,
// block inclusion, finality or latest checkpoint.

pub fn verify_opening(
    expected_network: &NetworkId,
    public: &PublicCheckpoint,
    opening: &PrivateOpening,
) -> Result<(), ChainAnchorError> {

    validate(expected_network, opening.state)?;

    if opening.network != *expected_network {
        return Err(
            ChainAnchorError::InvalidNetwork,
        );
    }

    let expected = calculate(
        expected_network,
        opening.state,
        &opening.salt,
    );

    if expected != public.commitment {
        return Err(
            ChainAnchorError::CommitmentMismatch,
        );
    }

    Ok(())
}

// The caller must independently verify that
// the checkpoint is authentic and sufficiently
// recent before using it as a trust reference.
//
// An advanced local generation is not accepted
// without a verified continuity proof.

pub fn compare_local(
    network: &NetworkId,
    public: &PublicCheckpoint,
    opening: &PrivateOpening,
    local: TrustedState,
) -> Result<(), ChainAnchorError> {

    verify_opening(network, public, opening)?;

    validate(network, local)?;

    if local.registry != opening.state.registry {
        return Err(
            ChainAnchorError::RegistryMismatch,
        );
    }

    if local.anchor.generation
        < opening.state.anchor.generation
    {
        return Err(
            ChainAnchorError::Rollback,
        );
    }

    if local.anchor.generation
        > opening.state.anchor.generation
    {
        return Err(
            ChainAnchorError::UnverifiedAdvance,
        );
    }

    if local.anchor.digest
        != opening.state.anchor.digest
    {
        return Err(
            ChainAnchorError::CommitmentMismatch,
        );
    }

    Ok(())
}

pub fn compare_store(
    network: &NetworkId,
    public: &PublicCheckpoint,
    opening: &PrivateOpening,
    store: &LocalAnchorStore,
) -> Result<(), ChainAnchorError> {

    let local = store.inspect()
        .map_err(|_| ChainAnchorError::Storage)?
        .ok_or(ChainAnchorError::MissingState)?;

    compare_local(
        network,
        public,
        opening,
        local,
    )
}

#[cfg(test)]
mod tests {

    use super::*;

    use crate::persistent_replay_r1c::Anchor;

    use crate::secure_anchor_r1c04::{
        TrustedAnchorStore,
        SecureReceiver,
    };

    use std::fs;

    use std::path::PathBuf;

    const NETWORK: NetworkId = [1; 32];

    fn state(generation: u64) -> TrustedState {

        TrustedState {
            registry: [7; 32],
            anchor: Anchor {
                generation,
                digest: [generation as u8; 32],
            },
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {

        fn new() -> Self {

            let mut random = [0u8; 16];

            OsRng.try_fill_bytes(&mut random)
                .unwrap();

            let path = std::env::temp_dir().join(
                format!(
                    "novbit-chain-{}-{:032x}",
                    std::process::id(),
                    u128::from_be_bytes(random),
                )
            );

            fs::create_dir(&path).unwrap();

            Self(path)
        }
    }

    impl Drop for TestDir {

        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn r1c06_01_commitment_creation() {

        let (public, opening) =
            prepare_checkpoint(
                NETWORK,
                state(1),
            ).unwrap();

        assert_ne!(
            public.commitment(),
            [0; 32],
        );

        assert_eq!(
            verify_opening(
                &NETWORK,
                &public,
                &opening,
            ),
            Ok(()),
        );
    }

    #[test]
    fn r1c06_02_public_encoding() {

        let (public, _) =
            prepare_checkpoint(
                NETWORK,
                state(1),
            ).unwrap();

        let bytes = public.encode();

        assert_eq!(bytes.len(), 41);

        assert_eq!(
            PublicCheckpoint::decode(&bytes),
            Ok(public),
        );
    }

    #[test]
    fn r1c06_03_randomized_commitments() {

        let (first, _) =
            prepare_checkpoint(
                NETWORK,
                state(1),
            ).unwrap();

        let (second, _) =
            prepare_checkpoint(
                NETWORK,
                state(1),
            ).unwrap();

        assert_ne!(first, second);
    }

    #[test]
    fn r1c06_04_wrong_network() {

        let (public, opening) =
            prepare_checkpoint(
                NETWORK,
                state(1),
            ).unwrap();

        assert_eq!(
            verify_opening(
                &[2; 32],
                &public,
                &opening,
            ),
            Err(
                ChainAnchorError::InvalidNetwork,
            ),
        );
    }

    #[test]
    fn r1c06_05_modified_commitment() {

        let (mut public, opening) =
            prepare_checkpoint(
                NETWORK,
                state(1),
            ).unwrap();

        public.commitment[0] ^= 1;

        assert_eq!(
            verify_opening(
                &NETWORK,
                &public,
                &opening,
            ),
            Err(
                ChainAnchorError::CommitmentMismatch,
            ),
        );
    }

    #[test]
    fn r1c06_06_modified_private_opening() {

        let (public, mut opening) =
            prepare_checkpoint(
                NETWORK,
                state(1),
            ).unwrap();

        opening.salt[0] ^= 1;

        assert_eq!(
            verify_opening(
                &NETWORK,
                &public,
                &opening,
            ),
            Err(
                ChainAnchorError::CommitmentMismatch,
            ),
        );
    }

    #[test]
    fn r1c06_07_invalid_format() {

        let (public, _) =
            prepare_checkpoint(
                NETWORK,
                state(1),
            ).unwrap();

        let mut bytes = public.encode();

        assert!(
            PublicCheckpoint::decode(
                &bytes[..40],
            ).is_err()
        );

        bytes[0] ^= 1;

        assert_eq!(
            PublicCheckpoint::decode(&bytes),
            Err(
                ChainAnchorError::InvalidFormat,
            ),
        );
    }

    #[test]
    fn r1c06_08_unsupported_version() {

        let (public, _) =
            prepare_checkpoint(
                NETWORK,
                state(1),
            ).unwrap();

        let mut bytes = public.encode();

        bytes[8] = 2;

        assert_eq!(
            PublicCheckpoint::decode(&bytes),
            Err(
                ChainAnchorError::UnsupportedVersion,
            ),
        );
    }

    #[test]
    fn r1c06_09_invalid_state() {

        assert!(matches!(
            prepare_checkpoint(
                NETWORK,
                state(0),
            ),
            Err(ChainAnchorError::InvalidState),
        ));

        assert!(matches!(
            prepare_checkpoint(
                [0; 32],
                state(1),
            ),
            Err(ChainAnchorError::InvalidNetwork),
        ));
    }

    #[test]
    fn r1c06_10_matching_local_state() {

        let (public, opening) =
            prepare_checkpoint(
                NETWORK,
                state(2),
            ).unwrap();

        assert_eq!(
            compare_local(
                &NETWORK,
                &public,
                &opening,
                state(2),
            ),
            Ok(()),
        );
    }

    #[test]
    fn r1c06_11_rollback_refused() {

        let (public, opening) =
            prepare_checkpoint(
                NETWORK,
                state(2),
            ).unwrap();

        assert_eq!(
            compare_local(
                &NETWORK,
                &public,
                &opening,
                state(1),
            ),
            Err(ChainAnchorError::Rollback),
        );
    }

    #[test]
    fn r1c06_12_unverified_advance_refused() {

        let (public, opening) =
            prepare_checkpoint(
                NETWORK,
                state(2),
            ).unwrap();

        assert_eq!(
            compare_local(
                &NETWORK,
                &public,
                &opening,
                state(3),
            ),
            Err(
                ChainAnchorError::UnverifiedAdvance,
            ),
        );
    }

    #[test]
    fn r1c06_13_registry_substitution() {

        let (public, opening) =
            prepare_checkpoint(
                NETWORK,
                state(2),
            ).unwrap();

        let mut wrong = state(2);

        wrong.registry[0] ^= 1;

        assert_eq!(
            compare_local(
                &NETWORK,
                &public,
                &opening,
                wrong,
            ),
            Err(
                ChainAnchorError::RegistryMismatch,
            ),
        );
    }

    #[test]
    fn r1c06_14_same_generation_wrong_digest() {

        let (public, opening) =
            prepare_checkpoint(
                NETWORK,
                state(2),
            ).unwrap();

        let mut wrong = state(2);

        wrong.anchor.digest[0] ^= 1;

        assert_eq!(
            compare_local(
                &NETWORK,
                &public,
                &opening,
                wrong,
            ),
            Err(
                ChainAnchorError::CommitmentMismatch,
            ),
        );
    }

    #[test]
    fn r1c06_15_persistent_store_integration() {

        let dir = TestDir::new();

        let path = dir.0.join("anchors");

        let store =
            LocalAnchorStore::create(&path)
                .unwrap();

        store.compare_and_set(
            None,
            state(1),
        ).unwrap();

        let (public, opening) =
            prepare_from_store(
                NETWORK,
                &store,
            ).unwrap();

        drop(store);

        let reopened =
            LocalAnchorStore::open(&path)
                .unwrap();

        assert_eq!(
            compare_store(
                &NETWORK,
                &public,
                &opening,
                &reopened,
            ),
            Ok(()),
        );
    }

    #[test]
    fn r1c06_16_disk_rollback_detected() {

        let dir = TestDir::new();

        let path = dir.0.join("anchors");

        let store =
            LocalAnchorStore::create(&path)
                .unwrap();

        store.compare_and_set(
            None,
            state(1),
        ).unwrap();

        let journal = path.join("anchors.bin");

        let old = fs::read(&journal).unwrap();

        store.compare_and_set(
            Some(state(1)),
            state(2),
        ).unwrap();

        let (public, opening) =
            prepare_from_store(
                NETWORK,
                &store,
            ).unwrap();

        fs::write(journal, old).unwrap();

        assert_eq!(
            compare_store(
                &NETWORK,
                &public,
                &opening,
                &store,
            ),
            Err(ChainAnchorError::Rollback),
        );
    }

    #[test]
    fn r1c06_17_empty_store_refused() {

        let dir = TestDir::new();

        let store =
            LocalAnchorStore::create(
                &dir.0.join("anchors"),
            ).unwrap();

        assert!(matches!(
            prepare_from_store(
                NETWORK,
                &store,
            ),
            Err(ChainAnchorError::MissingState),
        ));
    }

    #[test]
    fn r1c06_18_secure_receiver_integration() {

        let dir = TestDir::new();

        let provider =
            LocalAnchorStore::create(
                &dir.0.join("anchors"),
            ).unwrap();

        let receiver = SecureReceiver::create(
            &dir.0.join("messages"),
            8,
            provider,
        ).unwrap();

        let current = receiver.state().unwrap();

        let (public, opening) =
            prepare_checkpoint(
                NETWORK,
                current,
            ).unwrap();

        assert_eq!(
            compare_local(
                &NETWORK,
                &public,
                &opening,
                receiver.state().unwrap(),
            ),
            Ok(()),
        );
    }
}