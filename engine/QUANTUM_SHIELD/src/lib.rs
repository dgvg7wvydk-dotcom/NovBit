// RUSTSEC-2026-0620: experimental builds must use the serial backend.
// Cargo environment overrides can replace the workspace's rustflags.
#[cfg(not(all(
    curve25519_dalek_backend = "serial",
    not(curve25519_dalek_backend = "simd"),
    not(curve25519_dalek_backend = "fiat"),
    not(curve25519_dalek_backend = "avx512"),
    not(curve25519_dalek_backend = "unstable_avx512")
)))]
compile_error!("NOVBIT_CRYPTO_LOCK_CL1: SERIAL_REQUIRED");

#[cfg(novbit_production)]
compile_error!("NOVBIT_CRYPTO_LOCK_CL1: PRODUCTION_FORBIDDEN");

pub fn add(left: u64, right: u64) -> u64 {
    left + right
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = add(2, 2);
        assert_eq!(result, 4);
    }
}

pub mod quantum;

pub mod quantum_replay;

pub mod quantum_transaction;

pub mod quantum_ledger;

pub mod quantum_block;

pub mod quantum_pow;

pub mod quantum_difficulty;

pub mod quantum_money;

pub mod quantum_mining;

pub mod quantum_mining_chain;

pub mod hybrid_owner_r3;

// Module map (documentation only, no code change).
// Eleven modules are not declared here: they are included through #[path]
// attributes so that each one is a child of the module whose private
// fields it reads (Rust lets a child module see its parent's private items).
// Flattening them into this file would require making private fields of
// 9 structs pub(crate) (114 accesses), including QuantumLedger { balances,
// issued, fees } and ReplayRegistry { accepted, nonces }, which would let
// any module of the crate bypass their validation methods.
//
//   quantum_replay  -> quantum_persistence
//   quantum_block   -> quantum_block_persistence
//   quantum_ledger  -> quantum_ledger_persistence
//   quantum_ledger  -> quantum_settlement -> quantum_maturity
//                   -> quantum_consensus -> quantum_selection
//                   -> quantum_reorganization -> quantum_consensus_persistence
//                   -> quantum_consensus_store -> quantum_consensus_secure_store

