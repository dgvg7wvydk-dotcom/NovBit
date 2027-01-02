# White Paper addendum

2 January 2027. Applies to White Paper v0.3, in all five languages, to the original whitepaper and to Technical Requirements V2.2. Those documents describe the first Python prototype. They are kept unchanged. This page is current.

| Topic | Older documents | Published Rust engine, `hybride01` profile |
| --- | --- | --- |
| Spending signature | ECDSA on secp256k1 | Ed25519 **and** ML-DSA-65, both required |
| Software | Python prototype | Rust node, miner, wallet and local explorer |
| Accounting | Account balances (White Paper) | UTXO |
| Chain selection | Longest chain | Most cumulative work |
| Target interval | 10 seconds, then 10 minutes | 10 minutes |
| Halving | Every 210,000 blocks | Every 210,000 blocks |
| Maximum supply | About 21,000,000 | 21,000,000; theoretical emission 20,999,949.9769 |
| Amounts | Public | Public. Hidden amounts are research, not a feature of this profile |
| Blocks mined before opening | 91 blocks, 4,550 coins | **93 blocks, 4,650 NVB**, by the founder alone |
| Wallet file | Key in plain text | Encrypted with a password |

Still true: no mainnet, no market value, no external audit, no promise of return.

**Not claimed:** that NOVBIT is fully post-quantum, anonymous, audited or compliant with any regulation. Mining on smartphones, described as an ambition in the V3 roadmap, is not delivered.

## En français

Ces documents décrivent le premier prototype Python. Ils sont conservés sans changement ; cette page fait foi.

- **Signature :** ECDSA hier ; Ed25519 **et** ML-DSA-65 dans le moteur Rust publié.
- **Blocs du fondateur :** 93 blocs minés et 4 650 NVB, et non 91 blocs et 4 550.
- **Choix de la chaîne :** celle qui porte le plus de travail, et non la plus longue.
- **Montants :** publics. Les montants cachés au choix sont un objectif de recherche.
- **Toujours vrai :** ni mainnet, ni valeur de marché, ni audit externe, ni promesse de rendement.
