
use sha2::{Digest, Sha256};

pub type OutputId = [u8; 32];

#[cfg(not(feature = "testnet_prive"))]
const NETWORK: &[u8] =
    b"NOVBIT-V3.1-EXPERIMENTAL";

// DOMAINE01 integre (Claude, D-2) : les identifiants de sortie suivent le meme profil.
#[cfg(feature = "testnet_prive")]
const NETWORK: &[u8] = crate::transaction_intent::NETWORK;

const TX_DOMAIN: &[u8] =
    b"NOVBIT-TRANSACTION-OUTPUT-V1";

const COINBASE_DOMAIN: &[u8] =
    b"NOVBIT-COINBASE-OUTPUT-V1";

fn append_field(
    hasher: &mut Sha256,
    field: &[u8]
) {
    hasher.update(
        (field.len() as u64).to_le_bytes()
    );

    hasher.update(field);
}

pub fn transaction_output_id(
    transaction_intent: &OutputId,
    index: u32,
    owner: &OutputId,
    commitment: &[u8]
) -> OutputId {

    let mut hasher = Sha256::new();

    append_field(&mut hasher, NETWORK);
    append_field(&mut hasher, TX_DOMAIN);
    append_field(&mut hasher, transaction_intent);
    append_field(&mut hasher, &index.to_le_bytes());
    append_field(&mut hasher, owner);
    append_field(&mut hasher, commitment);

    hasher.finalize().into()
}

pub fn coinbase_output_id(
    previous_block: &OutputId,
    height: u64,
    index: u32,
    owner: &OutputId,
    commitment: &[u8]
) -> OutputId {

    let mut hasher = Sha256::new();

    append_field(&mut hasher, NETWORK);
    append_field(&mut hasher, COINBASE_DOMAIN);
    append_field(&mut hasher, previous_block);
    append_field(&mut hasher, &height.to_le_bytes());
    append_field(&mut hasher, &index.to_le_bytes());
    append_field(&mut hasher, owner);
    append_field(&mut hasher, commitment);

    hasher.finalize().into()
}

pub fn verify_transaction_output_id(
    claimed: &OutputId,
    transaction_intent: &OutputId,
    index: u32,
    owner: &OutputId,
    commitment: &[u8]
) -> bool {

    *claimed == transaction_output_id(
        transaction_intent,
        index,
        owner,
        commitment
    )
}

pub fn verify_coinbase_output_id(
    claimed: &OutputId,
    previous_block: &OutputId,
    height: u64,
    index: u32,
    owner: &OutputId,
    commitment: &[u8]
) -> bool {

    *claimed == coinbase_output_id(
        previous_block,
        height,
        index,
        owner,
        commitment
    )
}

#[cfg(test)]
mod tests {

    use super::*;
    use std::collections::HashSet;

    const TX: OutputId = [1; 32];
    const OWNER: OutputId = [2; 32];
    const COMMITMENT: OutputId = [3; 32];
    const PREVIOUS: OutputId = [4; 32];

    #[test]
    fn transaction_id_deterministic() {

        assert_eq!(
            transaction_output_id(
                &TX, 0, &OWNER, &COMMITMENT
            ),
            transaction_output_id(
                &TX, 0, &OWNER, &COMMITMENT
            )
        );
    }

    #[test]
    fn transaction_index_changes_id() {

        assert_ne!(
            transaction_output_id(
                &TX, 0, &OWNER, &COMMITMENT
            ),
            transaction_output_id(
                &TX, 1, &OWNER, &COMMITMENT
            )
        );
    }

    #[test]
    fn transaction_intent_changes_id() {

        assert_ne!(
            transaction_output_id(
                &TX, 0, &OWNER, &COMMITMENT
            ),
            transaction_output_id(
                &[5; 32], 0, &OWNER, &COMMITMENT
            )
        );
    }

    #[test]
    fn transaction_owner_changes_id() {

        assert_ne!(
            transaction_output_id(
                &TX, 0, &OWNER, &COMMITMENT
            ),
            transaction_output_id(
                &TX, 0, &[6; 32], &COMMITMENT
            )
        );
    }

    #[test]
    fn transaction_commitment_changes_id() {

        assert_ne!(
            transaction_output_id(
                &TX, 0, &OWNER, &COMMITMENT
            ),
            transaction_output_id(
                &TX, 0, &OWNER, &[7; 32]
            )
        );
    }

    #[test]
    fn transaction_correct_id_verified() {

        let id = transaction_output_id(
            &TX, 0, &OWNER, &COMMITMENT
        );

        assert!(verify_transaction_output_id(
            &id, &TX, 0, &OWNER, &COMMITMENT
        ));
    }

    #[test]
    fn transaction_forged_id_rejected() {

        let mut id = transaction_output_id(
            &TX, 0, &OWNER, &COMMITMENT
        );

        id[0] ^= 1;

        assert!(!verify_transaction_output_id(
            &id, &TX, 0, &OWNER, &COMMITMENT
        ));
    }

    #[test]
    fn coinbase_deterministic() {

        assert_eq!(
            coinbase_output_id(
                &PREVIOUS, 94, 0,
                &OWNER, &COMMITMENT
            ),
            coinbase_output_id(
                &PREVIOUS, 94, 0,
                &OWNER, &COMMITMENT
            )
        );
    }

    #[test]
    fn coinbase_different_branches() {

        assert_ne!(
            coinbase_output_id(
                &PREVIOUS, 94, 0,
                &OWNER, &COMMITMENT
            ),
            coinbase_output_id(
                &[8; 32], 94, 0,
                &OWNER, &COMMITMENT
            )
        );
    }

    #[test]
    fn coinbase_competing_miners() {

        assert_ne!(
            coinbase_output_id(
                &PREVIOUS, 94, 0,
                &OWNER, &COMMITMENT
            ),
            coinbase_output_id(
                &PREVIOUS, 94, 0,
                &[9; 32], &COMMITMENT
            )
        );
    }

    #[test]
    fn coinbase_height_changes_id() {

        assert_ne!(
            coinbase_output_id(
                &PREVIOUS, 94, 0,
                &OWNER, &COMMITMENT
            ),
            coinbase_output_id(
                &PREVIOUS, 95, 0,
                &OWNER, &COMMITMENT
            )
        );
    }

    #[test]
    fn coinbase_commitment_changes_id() {

        assert_ne!(
            coinbase_output_id(
                &PREVIOUS, 94, 0,
                &OWNER, &COMMITMENT
            ),
            coinbase_output_id(
                &PREVIOUS, 94, 0,
                &OWNER, &[10; 32]
            )
        );
    }

    #[test]
    fn coinbase_index_changes_id() {

        assert_ne!(
            coinbase_output_id(
                &PREVIOUS, 94, 0,
                &OWNER, &COMMITMENT
            ),
            coinbase_output_id(
                &PREVIOUS, 94, 1,
                &OWNER, &COMMITMENT
            )
        );
    }

    #[test]
    fn coinbase_correct_id_verified() {

        let id = coinbase_output_id(
            &PREVIOUS, 94, 0,
            &OWNER, &COMMITMENT
        );

        assert!(verify_coinbase_output_id(
            &id, &PREVIOUS, 94, 0,
            &OWNER, &COMMITMENT
        ));
    }

    #[test]
    fn coinbase_wrong_branch_rejected() {

        let id = coinbase_output_id(
            &PREVIOUS, 94, 0,
            &OWNER, &COMMITMENT
        );

        assert!(!verify_coinbase_output_id(
            &id, &[11; 32], 94, 0,
            &OWNER, &COMMITMENT
        ));
    }

    #[test]
    fn transaction_coinbase_domain_separation() {

        assert_ne!(
            transaction_output_id(
                &TX, 0, &OWNER, &COMMITMENT
            ),
            coinbase_output_id(
                &TX, 94, 0,
                &OWNER, &COMMITMENT
            )
        );
    }

    #[test]
    fn output_id_uniqueness_sample() {

        let mut ids = HashSet::new();

        for index in 0..10_000u32 {

            let id = transaction_output_id(
                &TX, index,
                &OWNER, &COMMITMENT
            );

            assert!(ids.insert(id));
        }

        assert_eq!(ids.len(), 10_000);

        println!("Generated identifiers: 10000");
        println!("Observed collisions: 0");
    }

    #[test]
    fn coinbase_branch_identity_sample() {

        let mut ids = HashSet::new();

        for n in 0..1000u64 {

            let mut previous = [0u8; 32];

            previous[..8].copy_from_slice(
                &n.to_le_bytes()
            );

            let id = coinbase_output_id(
                &previous, 94, 0,
                &OWNER, &COMMITMENT
            );

            assert!(ids.insert(id));
        }

        assert_eq!(ids.len(), 1000);

        println!("Simulated parent hashes: 1000");
        println!("Observed identifier collisions: 0");
    }
}

