# NovBIT

**Your money. Your freedom. Your choice.**  
*Ton argent. Ta liberté. Ton choix.*

NovBIT is an experimental, open-source peer-to-peer digital currency inspired by the early principles of Bitcoin: independently verifiable transactions, transparent monetary rules and a network that aims to operate without a central authority.

The project is at the prototype stage. Its goal is to enable people to hold and transfer their own funds and, eventually, make everyday payments. It seeks contributors to test these ideas, review the code and build an independent network together.

**Founder:** John Doe · **License:** MIT

## Read the books / Lire les livres

The Black Book presents a critique of the existing financial system. The White Paper explains the proposed alternative, its technical design, economic principles, limitations and roadmap.

| Language / Langue | White Paper v0.3 | Black Book |
| --- | --- | --- |
| 🇫🇷 Français | [Livre Blanc](NovBIT_Livre_Blanc_v0.3.pdf) | [Livre Noir](NovBIT_Le_Livre_Noir.pdf) |
| 🇬🇧 English | [White Paper](NovBIT_White_Paper_v0.3_EN.pdf) | [Black Book](NovBIT_The_Black_Book_EN.pdf) |
| 🇪🇸 Español | [Libro Blanco](NovBIT_White_Paper_v0.3_ES.pdf) | [Libro Negro](NovBIT_El_Libro_Negro_ES.pdf) |
| 🇨🇳 简体中文 | [白皮书](NovBIT_White_Paper_v0.3_ZH.pdf) | [黑皮书](NovBIT_The_Black_Book_ZH.pdf) |
| 🇯🇵 日本語 | [白書](NovBIT_White_Paper_v0.3_JA.pdf) | [黒書](NovBIT_The_Black_Book_JA.pdf) |

[Original technical whitepaper (archive)](NOVBIT%20whitepaper.pdf)

## Mission

- **Autonomy:** users should be able to control their own private keys.
- **Transparency:** monetary issuance, network rules and source code should be publicly verifiable.
- **Decentralization:** no person, including the founder, should have special authority over other people's funds.
- **Accessibility:** develop wallets and payment tools that are usable by everyone.
- **Privacy:** protect personal information while making monetary rules accountable.

These are design objectives, not claims that the current prototype already achieves them.

## Technical overview

The current prototype is a Python implementation with no external dependencies reported in the original documentation.

| Parameter | Declared value |
| --- | --- |
| Initial block reward | 50 NOVBIT |
| Halving interval | 210,000 blocks |
| Target maximum supply | Approximately 21,000,000 NOVBIT |
| Target block time | Approximately 10 minutes |
| Proof of work | SHA-256 |
| Signatures | ECDSA on secp256k1 |
| Genesis block date | December 20, 2026 |

The founder reports having mined 91 blocks before public participation, corresponding to 4,550 NOVBIT at the declared initial reward. These claims require independent verification. The initial distribution and treatment of these coins must be publicly documented before a public launch.

## Quick start

Python 3.8 or later is required, according to the original project documentation.

Download the repository or obtain the [source code](novbit.py). Open a terminal in the project directory and run:

```bash
python novbit.py demo
```

Other commands documented in the original README:

```bash
python novbit.py node --port 5000 --mine
python novbit.py balance
python novbit.py send <address> <amount>
```

To test connecting to a trusted peer, use the actual peer address in place of the placeholder:

```bash
python novbit.py node --port 5000 --peer http://<node-address>:5000 --mine
```

**Security:** the prototype creates a wallet in `wallet.json`. Back it up securely and never publish or share its private key. Use a disposable experimental wallet and test environment; do not rely on this prototype for real funds or expose an unreviewed node to the public internet.

## Roadmap

- [x] Publish the prototype source code and project documents.
- [ ] Obtain independent code and security reviews.
- [ ] Verify consensus, monetary issuance and the initial blocks with independent nodes.
- [ ] Agree publicly on initial distribution and launch conditions.
- [ ] Develop accessible wallets, an explorer and payment tools.
- [ ] Test network resilience before considering real-world use.

## Join the project

Developers, security researchers, miners, translators and interested users are invited to contribute. Review the code, report bugs through the Issues tab and propose improvements through the Pull requests tab. Constructive criticism and reproducible tests are welcome.

## En français

NovBIT est un projet expérimental de monnaie numérique pair-à-pair. Son ambition est de permettre à chacun de détenir et de transférer ses fonds, dans un réseau dont les règles sont vérifiables publiquement. Les deux livres sont disponibles en cinq langues dans le tableau ci-dessus.

Le projet recherche des développeurs et des participants pour vérifier les premiers blocs, renforcer la sécurité et construire ensemble un réseau réellement décentralisé. Le prototype n'est pas encore un système de paiement éprouvé.

## International community

- Español: proyecto experimental de moneda digital entre pares; buscamos colaboradores para verificar y mejorar el protocolo.
- 简体中文：NovBIT 是一个实验性的点对点数字货币项目，欢迎开发者参与验证与改进。
- 日本語：NovBIT は実験的なピアツーピアデジタル通貨プロジェクトです。検証と改善への参加を歓迎します。

## Status and license

NovBIT is experimental and has not been independently audited. It has no guaranteed monetary value or returns. The project is not an investment offer. See the White Paper for limitations and the security work still required.

Source code license: [MIT](LICENSE).

**John Doe — NovBIT**
