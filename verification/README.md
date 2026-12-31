# NOVBIT — public verification sample 0.1

NOVBIT is an independent research project exploring a Rust proof-of-work blockchain with hybrid post-quantum signatures. The original Python prototype is a historical stage of the project, not the current Rust engine. This small, standalone Python verifier is a new, separate tool for examining a fixed laboratory sample. It is not a node, miner, wallet, or the full engine.

## Run the checks

Python 3.8 or later (tested here with Python 3; other environments not yet independently tested); no external packages, internet connection, administrator rights or wallet required. In this directory:

```sh
python verify_headers.py
python -m unittest -v test_verify_headers
```

On Windows, `py -3` can be used instead of `python` if the Python launcher is installed.

The 25,856-byte `headers.bin` contains 202 serialized laboratory headers, heights 94–295 inclusive. Their SHA-256 is `750d320513e16890327c8d31eea04b7209da0efb930f8ca2110080031f28fd4d`.

The tool checks the fixed sample format, ID, height sequence, parent hashes, timestamps relative to the preceding sample header, fixed stated target, header proof-of-work and cumulative sample work. Expected checkpoints:

| Headers | Height | Tip SHA-256 | Sample work |
|---:|---:|---|---:|
| 120 | 213 | `00a539ccbfa939a4df0df1008bb0aac7f558a3244208e0ee76cef19af6ba89dd` | 30,720 |
| 202 | 295 | `0001238b97a3f29fb8ee438193c8e0580b45b9b1114343dc42f1cf95d45044c1` | 51,712 |

## What the sample does NOT establish

The sample starts from a supplied reference at height 93; it does not establish the history up to that point. It contains no transaction bodies, public or private wallet keys, signatures or spending data. It cannot verify Merkle commitments against transaction bodies, hybrid signatures, monetary conservation, difficulty transitions, finality, network behavior or mainnet readiness. Matching the embedded hash is an integrity check, not independent publisher authentication. No real funds are involved. Other experiments are ongoing; none is offered as a finished feature here.

The founder has authorized this verification tool and sample under the MIT license (see LICENSE). No compiled Rust or WebAssembly module is included. The private NOVBIT engine and separate research projects are not released or licensed by this kit.
