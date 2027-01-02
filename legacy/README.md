# Obsolete prototype

`novbit.py` is the first teaching prototype of NOVBIT. It is kept for history only.

- It signs with **ECDSA on secp256k1**. It has no Ed25519 and no ML-DSA-65 code, and is **not** quantum-resistant.
- Its rules are not the engine's rules: halving every 100 blocks, 10 seconds per block.
- It stores the private key unencrypted in `wallet.json`. Never use it for anything of value, and never publish that file.

Only a warning header was added. The original file is in the Git history, SHA-256 `e3b7482725a31ca2908007f7532385c913c12198739ec368495c15c53af977b0`.

The current code is in [`../engine`](../engine/README.md).
