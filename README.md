# NOVBIT — experimental hybrid post-quantum cryptocurrency (Rust)

pqb-verify-214

> **Status: experimental. Laboratory only. No mainnet, no public testnet, no public token, no real value.**
> We are actively seeking **independent technical and cryptographic review**. This is not audited software. Do not use it with anything of value.

NOVBIT is a UTXO proof-of-work chain written in Rust:
- **Hybrid spending signatures**: in the published `hybride01` profile, every spend requires **both** Ed25519 **and** ML-DSA-65 (FIPS 204).
- **A conservative, fixed monetary policy**: 21,000,000 NVB cap, 50 NVB reward halved every 210,000 blocks; theoretical emission 20,999,949.9769 NVB.
- **Design goal, not available yet**: confidential amounts at the user's choice, visible or hidden per output. Today amounts are **public** in the hybrid profile. Hidden amounts exist only in a separate experimental profile (AGREG01), without hybrid signatures.

## Repository

| Path | Content |
| --- | --- |
| [`engine/`](engine/README.md) | **The Rust engine**: node, miner, wallet, local explorer, and a separate Python checker |
| [`replay/`](replay/README.md) | Reproducible build, sample chain, expected values |
| [`verification/`](verification/README.md) | Earlier header-only sample. Its text predates the release of the engine |
| [`legacy/`](legacy/README.md) | **Obsolete** Python prototype, ECDSA only. Not the engine |
| [`WHITEPAPER_ADDENDUM.md`](WHITEPAPER_ADDENDUM.md) | What changed since the White Paper, in English and French |

## What we are asking reviewers to look at (3 questions)
1. **Invisible inflation.** The confidential profile (AGREG01) uses Pedersen commitments and Bulletproofs, which are only *computationally* binding under the discrete-log assumption. If that assumption breaks (e.g. a quantum computer), could someone create money invisibly? We consider this an **open, unaudited risk** and are studying post-quantum fixes (switch commitments / lattice / hash-STARK). Is our analysis correct, and is a planned fix sound?
2. **Storage recovery and consensus.** Can any sequence of crashes, compaction or deep reorg cause a loss or creation of funds, or a silently dropped acknowledged block? See `chaine.rs`.
3. **Post-quantum scope.** Spends are hybrid, but **node identity is still Ed25519 only, node traffic is not encrypted**, and confidential amounts are not post-quantum. We do **not** claim NOVBIT is "fully post-quantum". Is our stated scope accurate?

## Honest status
- **Hybrid spend signatures**: implemented and enforced in the `hybride01` laboratory profile. Two separately written implementations from this project, the Rust node and a Python checker, agree on an 867 MB laboratory chain: 100,000 transactions, 156,156 hybrid signatures. That chain is not published here. A small one is, in `replay/`.
- **Storage and consensus**: several rounds of internal review. All tests pass at this tag.
- **Independent replay (B-05B)**: a replay from source has been done only **within the project's own trust circle**. A **truly independent third-party replay is still open and required before any mainnet**.
- **External cryptographic audit**: not done. **External legal review (MiCA/AMLR)**: not done.
- **Majority-mining (51%) risk**: not solved.

## Build and verify

```sh
git clone https://github.com/dgvg7wvydk-dotcom/NovBit.git
cd NovBit/engine/GUARDIAN_CORE
cargo build --locked --release -p novbit_core_bridge --features "hybride01 reseau_tx" \
  --bin novbit_node01 --bin novbit_mineur --bin novbit_portefeuille --bin novbit_explorateur
```

**The `hybride01` feature is required.** Without it, the crate builds older profiles that do not use hybrid signatures. Then follow [`replay/README.md`](replay/README.md) to compare the build and replay the sample chain.

There is no public network to join. The tag name `v0.1-testnet` refers to the engine's test profile. A public testnet is a goal, with no date. Never use a real private key or wallet with this software.

## The initial chain
The original chain has 94 blocks, heights 0 to 93: a genesis block that issued nothing, and **93 mined blocks, 4,650 NVB**. The founder mined all of them alone, before any public participation. Older documents say 91 blocks: that figure is out of date. This chain is not published here and has not been independently verified. How these coins are treated must be decided and documented before any launch.

## How to report something
- Open an **Issue** for bugs and questions.
- For security findings, see **[SECURITY.md](SECURITY.md)**. Contact: johndoe-novbit@proton.me

## Older documents
They are kept unchanged for transparency and describe the first prototype, or goals that are not delivered. **Where they differ, this README and the [addendum](WHITEPAPER_ADDENDUM.md) are current.**

| Language | White Paper v0.3 | Black Book |
| --- | --- | --- |
| Français | [Livre Blanc](NovBIT_Livre_Blanc_v0.3.pdf) | [Livre Noir](NovBIT_Le_Livre_Noir.pdf) |
| English | [White Paper](NovBIT_White_Paper_v0.3_EN.pdf) | [Black Book](NovBIT_The_Black_Book_EN.pdf) |
| Español | [Libro Blanco](NovBIT_White_Paper_v0.3_ES.pdf) | [Libro Negro](NovBIT_El_Libro_Negro_ES.pdf) |
| 简体中文 | [白皮书](NovBIT_White_Paper_v0.3_ZH.pdf) | [黑皮书](NovBIT_The_Black_Book_ZH.pdf) |
| 日本語 | [白書](NovBIT_White_Paper_v0.3_JA.pdf) | [黒書](NovBIT_The_Black_Book_JA.pdf) |

[V3 roadmap](NOVBIT_V3_ROADMAP_EN.md)

## License and scope
**License: [MIT](LICENSE).** Dependencies keep their own licenses. Research software. Nothing here is an offer of a financial product or a promise of return.

---
*FR — NOVBIT est une cryptomonnaie UTXO expérimentale en Rust. Dans le profil publié, chaque dépense exige deux signatures : Ed25519 et ML-DSA-65. Les montants y sont publics : les montants cachés au choix sont un objectif, pas encore une fonction. Laboratoire uniquement : aucun mainnet, aucun réseau d'essai public, aucune valeur, aucun audit externe. L'ancien `novbit.py` (ECDSA) est dépassé et rangé dans `legacy/`. Nous cherchons une revue indépendante : les trois questions sont ci-dessus.*
