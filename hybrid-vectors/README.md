# NOVBIT hybrid signature: key model, measured cost, negative vectors

Profile `hybride01`, engine commit `55987cb` (published as `v0.1-testnet`). Laboratory only. Not audited.

## Key model
- Two different key pairs per address: Ed25519 and ML-DSA-65. **Neither is derived from the other.**
- Both come from **one** random 32-byte wallet seed, through HKDF-SHA256 with separate labels (`ed25519`, `ml-dsa-65`), bound to the network, account and index. The ML-DSA-65 key uses the FIPS 204 key generation seed.
- The user backs up **one** text (Bech32m, `novlabseed1...`). Whoever gets that seed gets both keys: the hybrid protects against a broken algorithm, not against a stolen seed.

## Measured (release build, one thread, Xeon 2.3 GHz virtual machine)
| | |
| --- | --- |
| Authorization (both public keys + both signatures) | 5,357 bytes |
| Payment, 1 input, 2 outputs | 5,649 bytes |
| Payment, 5 inputs of one owner, 2 outputs | 5,777 bytes (one authorization per distinct owner) |
| Verify both signatures | 0.20 to 0.23 ms, of which about 0.05 ms for Ed25519 |
| Block with 64 ordinary payments (the limit is 64 transactions) | 361,841 bytes, 24 ms to decode and apply |
| Heaviest block tested, 512 authorizations (the limit) | 2,797,761 bytes, 196 ms |
| Replay of a laboratory chain: 1,679 blocks, 100,000 transactions, 156,156 authorizations, 867 MB | 69 s from local disk |

Projection, **not measured**, for one year of full blocks every 10 minutes: 19 GB and about 21 minutes of verification with ordinary payments; 147 GB and about 3 hours in the heaviest case. Network download time is not included.

## Vectors
`hybrid_negative_vectors.json`: 20 cases, 2 accepted, 18 rejected. Nine have a **valid Ed25519 signature and an invalid ML-DSA-65 signature**; six have the opposite. Keys are public test keys.

- `python3 verify.py hybrid_negative_vectors.json` shows each half alone, then the rule. Needs `cryptography` with ML-DSA (50.0.1 used).
- `generate.py` made them without any NOVBIT code. ML-DSA signing may be randomized, so a new run gives other, equally valid bytes.
- `vecteurs_negatifs.rs` runs them in the Rust engine: put it in `core/tests/` and the JSON in `core/tests/data/`. Rust and Python agree on all 20.

Scope: these vectors test the signature rule on a payload. They do not cover whole transactions (owner mismatch, signature count, amounts), which are covered by Rust tests such as `jamais_une_seule_signature`. For Ed25519, the strict rule matters: canonical S, no small order key or R.
