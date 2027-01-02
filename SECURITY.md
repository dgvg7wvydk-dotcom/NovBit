# Security policy — NOVBIT

NOVBIT is **experimental, laboratory-only** software. There is **no mainnet and no real value** at stake today. We nonetheless take security seriously and welcome responsible disclosure.

## How to report a vulnerability
- **Preferred:** email **johndoe-novbit@proton.me**.
- You may encrypt your report; a PGP key may be published later (optional).
- If you cannot email and the **Security** tab offers "Report a vulnerability", use it: the report stays private.
- Please do **not** open a public Issue for a security flaw until we have agreed on disclosure.

Tell us: what the issue is, how to reproduce it, the affected file and commit, and the impact you believe it has. A reproducible test is ideal. Never send a private key, a wallet file or a password.

## What we care about most (in scope)
1. **Invisible inflation / monetary conservation**: any way to create, duplicate or inflate funds, including in the experimental confidential-amount profile (AGREG01) under a broken discrete-log assumption.
2. **Storage recovery and consensus**: any crash, compaction or reorg sequence that loses or creates funds, or drops an acknowledged block (`engine/GUARDIAN_CORE/src/bin/novbit_node01/chaine.rs`).
3. **Signature / authorization**: any way to spend, in the `hybride01` profile, without valid Ed25519 **and** ML-DSA-65 signatures.
4. **Network**: node crashes, eclipse or isolation, denial of service.

## Known limits of this version
These are documented, not secrets. Concrete exploits of them are still welcome.

- No external security or cryptography audit.
- Node-to-node traffic is not encrypted, and node identity is Ed25519 only. Run nodes on a private network.
- Confidential amounts are not post-quantum, and are not part of the hybrid profile.
- Proof of work is SHA-256. A small network can be overpowered by a majority miner. This is not solved.
- This tag can refuse to start after some damage to its acknowledgement file. Keep copies of the data directory. A later laboratory version improves recovery; it is not published yet.
- Side channels, real power cuts and networks of several physical machines have not been tested.
- The dependency `clear_on_drop` is unmaintained. `curve25519-dalek` is deliberately built with its serial backend.

## Our commitments
- We acknowledge reports as quickly as we can and keep you updated.
- We credit reporters who wish to be credited.
- **No bug bounty is active today.** One is planned alongside a future public testnet; until then, disclosures are handled on a best-effort basis.

## A note to everyone
- Laboratory coins are **valueless**. Never send a real private key, `wallet.json` or secret to a NOVBIT node, and never commit one to this repository.
- Some tests contain fixed keys, such as the public RFC 8032 test vector. They protect nothing.
- The historical chain (93 mined blocks / 4,650 NVB) is preserved.
