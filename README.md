# NOVBIT

**Experimental proof-of-work blockchain research — building toward post-quantum security.**

NOVBIT is an independent research and development project. This repository contains historical project material and an open verification sample. The original Python prototype is not the current Rust engine. The Rust engine and other unpublished research are maintained separately in a private laboratory repository.

## Try it yourself

Start with [Verification Preview 0.1](verification/README.md). It contains a small, MIT-licensed standalone Python program, tests, and **202 laboratory block headers**. No packages, network connection or special permissions are required.

From the `verification` directory:

```sh
python verify_headers.py
python -m unittest -v test_verify_headers
```

Expected checkpoint: 202 headers, height 295, cumulative sample work 51,712. This verifies header links and sample proof of work — not transaction validity or cryptocurrency ownership.

## Laboratory progress

| Research milestone | Status |
|---|---|
| Rust hybrid-signature consensus prototype | Developed and tested in the laboratory |
| 100,000-transaction experiment | Reported laboratory result; not network throughput |
| LAB8.1 Windows test campaign | 130 successful checks, as recorded on the founder's PC |
| PC–iPhone verification | Private Wi-Fi client-server test completed; not a full multi-node network |
| External security review and physical multi-node tests | Pending |

## Research roadmap

- Post-quantum signature verification and confidential payments.
- SHIELD-51: research into majority-mining risk and finality.
- Wallet protection, offline payments and post-quantum smart contracts.
- Network robustness, performance, reproducible tests and deployment.

Research features are not presented as deployed or proven secure. No public testnet or mainnet is running under this preview. No token sale or investment solicitation.

## Developers and independent testers

We welcome reproducible feedback on the public sample. Please use GitHub Issues for ordinary verification results and questions; do not post secret material or security-sensitive findings there. The future invited Developer Preview is a separate, not-yet-released package. Contact the founder via GitHub if you are interested in participating.

The existing historical documents and commits are retained for transparency; older descriptions may not reflect the current laboratory status. New verification files are MIT-licensed (see [license](verification/LICENSE)). This release does not publish or grant a license to the private Rust engine or unpublished research.

— JohnDoe-NovBit
