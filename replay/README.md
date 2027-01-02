# Verify it yourself

Three independent checks. None needs a key or a wallet.

## 1. Reproducible build

From `engine`, on Linux with Rust 1.100.1. Run `cargo fetch --locked` in `GUARDIAN_CORE` first, because the script then builds offline.

```sh
bash scripts/compiler_reproductible.sh . /tmp/novbit-build
```

It builds twice in two different folders and compares. Measured on Linux x86-64, `rustc 1.100.1 (20ddd0171 2026-11-25)`:

| Program | SHA-256 |
| --- | --- |
| `novbit_node01` | `a85a47793a748c69f9a3bb782308e71ec7796f399a5c050d37b3b9e3a0b90675` |
| `novbit_mineur` | `9e21f8125377e718edb9264d2498dcd03a42db274fe534c25036574646cc95cf` |
| `novbit_portefeuille` | `c85af209bc527fed158bf54508224e1da81cb6c99931ca05b3f9870e20939871` |
| `novbit_explorateur` | `8f294635667a1fac3d7256580f257ed850e2a9f6ba4cb04cc22196658fcc2f8c` |

Another compiler, linker or system can give other values. The two builds should still match each other.

## 2. Replay by two implementations

`chain.dat` is a small laboratory chain made for this publication: 105 blocks, heights 94 to 198, with 3 payments, each authorised by one Ed25519 and one ML-DSA-65 signature. The script builds the node, runs the tests, replays the chain in Rust **and** in separate Python code, compares every value with `ATTENDU.json`, then alters one signature and checks that both refuse it.

It needs Python 3 with a `cryptography` release that supports ML-DSA (50.0.1 was used), and libsodium. From the root of the repository:

```sh
bash engine/scripts/rejeu_b05.sh replay/chain.dat replay/ATTENDU.json \
  807082881bafcd8eed8665abb849409f72e44bd6342af26c2b01c23c5f48380a /tmp/novbit-replay
```

The last line must start with `VERDICT : ACCORD EXACT`.

| Expected value | |
| --- | --- |
| Height | 198 |
| Tip | `001a0126c395463c8b3753411c8cb6e037f6d4a8be76579eb284106dcdb86c2d` |
| Emission at height 198 | 9,900 NVB |
| Hybrid signatures checked | 3 |

## 3. File hashes

From `engine`: `sha256sum -c --quiet SHA256SUMS.txt`

## What this does not prove

- The chain starts from a **synthetic reference state at height 93**. It carries 4,650 NVB as an unassigned total. It is **not** the founder's original chain, and proves nothing about it.
- Its proof of work is light. It proves neither age nor cost.
- It is a small sample. The same checks were run in the laboratory on an 867 MB chain of 1,679 blocks, 100,000 transactions and 156,156 hybrid signatures, which is not published here.
- Agreement between two implementations is not a cryptographic audit.
