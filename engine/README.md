# NOVBIT hybrid engine (Rust)

Laboratory code. No mainnet, no public test network, no external audit. Coins created with it have no value.

The Rust files, manifests and both `Cargo.lock` files are byte-identical to the internal laboratory base LAB7.1. Only internal notes, packaging kits and third-party wheels were left out. Most comments and program names are in French.

## Where to look

| Path | Content |
| --- | --- |
| `GUARDIAN_CORE/core/src/hybride01.rs` | Hybrid spending: Ed25519 **and** ML-DSA-65 |
| `GUARDIAN_CORE/core/src/transaction_intent.rs` | What is signed |
| `GUARDIAN_CORE/core/src/block.rs`, `money.rs` | Block rules, supply, halving, maturity |
| `GUARDIAN_CORE/core/tests/hybride01.rs` | Tests, including missing or altered signatures |
| `GUARDIAN_CORE/src/bin/novbit_node01.rs` | Node |
| `GUARDIAN_CORE/src/bin/novbit_{mineur,portefeuille,explorateur}.rs` | Miner, wallet, local explorer |
| `ORACLE/oracle_hybride01.py` | Separate Python implementation of the chain rules |

Hybrid signatures are enforced by the `hybride01` build profile. **Without that feature, the crate builds older profiles that do not use them.** Other modules (`privacy`, `guardian_integrity`, `shield51`, payment proofs, immune memory) are experiments. They are not part of the hybrid consensus and nothing is claimed about them.

## Build and test

Rust 1.100.1 was used. From `GUARDIAN_CORE`:

```sh
cargo build --locked --release -p novbit_core_bridge --features "hybride01 reseau_tx" --bin novbit_node01 --bin novbit_mineur --bin novbit_portefeuille --bin novbit_explorateur
cargo test  --locked --release -p novbit_bulletproofs --features hybride01
cargo test  --locked --release -p novbit_core_bridge --features "hybride01 reseau_tx" --bin novbit_node01
```

See [`../replay`](../replay/README.md) for the reproducible build and the replay.
